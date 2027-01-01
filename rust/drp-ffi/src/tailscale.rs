// SPDX-License-Identifier: Apache-2.0
//! UniFFI surface for the embedded tsnet node: `TailscaleManager`.
//!
//! The node lifecycle follows ADR-0005: `start` is non-blocking and begins the
//! login flow; `status` polls `tailscale_status_json` (in-memory LocalAPI,
//! survives iOS suspension) for `AuthURL` / `BackendState`; the UI opens
//! `AuthURL` in `ASWebAuthenticationSession` and polls `wait_running`.
//!
//! The node is app-global and is installed into `drp_session::transport` so
//! `TransportConfig::Tailscale` sessions dial through it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use drp_session::transport;
use drp_tailscale::{BackendState, Node, NodeConfig, Status, TailscaleError};

/// A peer visible on the tailnet.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TailscalePeerFfi {
    pub id: String,
    pub hostname: String,
    pub dns_name: String,
    pub os: String,
    pub ips: Vec<String>,
    pub online: bool,
}

/// Snapshot of the embedded node's state.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TailscaleStatusFfi {
    /// `NoState`, `NeedsLogin`, `NeedsMachineAuth`, `Stopped`, `Starting`,
    /// `Running`, or an unknown future state string.
    pub state: String,
    /// Login URL to present while the node is in `NeedsLogin`.
    pub auth_url: Option<String>,
    /// Tailnet IPs (IPv4 first when assigned).
    pub ips: Vec<String>,
    /// Hostname this node registered with.
    pub hostname: String,
    /// MagicDNS name (no trailing dot).
    pub dns_name: String,
    /// MagicDNS suffix of the tailnet.
    pub magic_dns_suffix: String,
    /// Health warnings reported by the backend.
    pub health: Vec<String>,
    /// Peers on the tailnet.
    pub peers: Vec<TailscalePeerFfi>,
}

impl From<Status> for TailscaleStatusFfi {
    fn from(s: Status) -> Self {
        Self {
            state: s.backend_state.as_str().to_string(),
            auth_url: if s.auth_url.is_empty() {
                None
            } else {
                Some(s.auth_url)
            },
            ips: s.tailscale_ips,
            hostname: s.hostname,
            dns_name: s.dns_name,
            magic_dns_suffix: s.magic_dns_suffix,
            health: s.health,
            peers: s
                .peers
                .into_iter()
                .map(|p| TailscalePeerFfi {
                    id: p.id,
                    hostname: p.hostname,
                    dns_name: p.dns_name,
                    os: p.os,
                    ips: p.tailscale_ips,
                    online: p.online,
                })
                .collect(),
        }
    }
}

/// Errors surfaced to Swift.
#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum TailscaleErrorFfi {
    #[error("{message}")]
    Failed { message: String },
}

impl From<TailscaleError> for TailscaleErrorFfi {
    fn from(e: TailscaleError) -> Self {
        TailscaleErrorFfi::Failed {
            message: e.to_string(),
        }
    }
}

struct ManagerState {
    node: Option<Node>,
    hostname: String,
    state_dir: PathBuf,
    control_url: Option<String>,
    auth_key: Option<String>,
}

/// The app-global embedded Tailscale node.
#[derive(uniffi::Object)]
pub struct TailscaleManager {
    state: Mutex<ManagerState>,
}

#[uniffi::export]
impl TailscaleManager {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ManagerState {
                node: None,
                hostname: "drp-portal".into(),
                state_dir: PathBuf::new(),
                control_url: None,
                auth_key: None,
            }),
        })
    }

    /// Set the auth key used on the next `start` (advanced / CI path).
    pub fn set_auth_key(&self, key: String) {
        if let Ok(mut st) = self.state.lock() {
            st.auth_key = if key.is_empty() { None } else { Some(key) };
        }
    }

    /// Start the node (non-blocking). Node identity persists in `state_dir`.
    /// Calling `start` on an already-running node returns its current status.
    pub fn start(
        &self,
        hostname: String,
        state_dir: String,
        control_url: Option<String>,
    ) -> Result<TailscaleStatusFfi, TailscaleErrorFfi> {
        crate::init_logging();
        let mut st = self.state.lock().map_err(|_| TailscaleErrorFfi::Failed {
            message: "tailscale manager lock poisoned".into(),
        })?;
        if let Some(node) = &st.node {
            if !node.is_closed() {
                return node.status().map(Into::into).map_err(Into::into);
            }
        }
        st.hostname = hostname.clone();
        st.state_dir = PathBuf::from(&state_dir);
        st.control_url = control_url.clone();

        std::fs::create_dir_all(&st.state_dir).map_err(|e| TailscaleErrorFfi::Failed {
            message: format!("could not create state dir: {e}"),
        })?;

        let mut config = NodeConfig::new(&st.state_dir, hostname);
        config.control_url = control_url;
        config.auth_key = st.auth_key.clone();

        let node = Node::new(config)?;
        // tsnet is very chatty; keep it quiet unless DRP_TS_LOG is set, in
        // which case its default logger writes to stderr (Xcode console).
        if std::env::var_os("DRP_TS_LOG").is_none() {
            let _ = node.set_log_discard();
        }
        node.start()?;
        let status = node.status()?;
        transport::set_tailscale_node(node.clone());
        st.node = Some(node);
        Ok(status.into())
    }

    /// Current node status (from `tailscale_status_json`).
    pub fn status(&self) -> Result<TailscaleStatusFfi, TailscaleErrorFfi> {
        let node = {
            let st = self.state.lock().map_err(|_| TailscaleErrorFfi::Failed {
                message: "tailscale manager lock poisoned".into(),
            })?;
            st.node.clone()
        };
        let node = node.ok_or_else(|| TailscaleErrorFfi::Failed {
            message: "tailscale node is not started".into(),
        })?;
        node.status().map(Into::into).map_err(Into::into)
    }

    /// Poll until the node reaches `Running`, or `timeout_ms` elapses.
    ///
    /// Blocking: call from a background task on the Swift side.
    pub fn wait_running(&self, timeout_ms: u64) -> Result<TailscaleStatusFfi, TailscaleErrorFfi> {
        let node = {
            let st = self.state.lock().map_err(|_| TailscaleErrorFfi::Failed {
                message: "tailscale manager lock poisoned".into(),
            })?;
            st.node.clone()
        };
        let node = node.ok_or_else(|| TailscaleErrorFfi::Failed {
            message: "tailscale node is not started".into(),
        })?;
        node.wait_running(Duration::from_millis(timeout_ms))
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Foreground hook: probe the loopback listener and restart the node if it
    /// is stale (the OS can reclaim the loopback TCP listener while suspended).
    /// Identity persists in the state dir, so no re-login is needed.
    pub fn on_foreground(&self) -> Result<TailscaleStatusFfi, TailscaleErrorFfi> {
        let node = {
            let st = self.state.lock().map_err(|_| TailscaleErrorFfi::Failed {
                message: "tailscale manager lock poisoned".into(),
            })?;
            st.node.clone()
        }
        .ok_or_else(|| TailscaleErrorFfi::Failed {
            message: "tailscale node is not started".into(),
        })?;
        if node.is_closed() {
            return Err(TailscaleErrorFfi::Failed {
                message: "tailscale node is closed".into(),
            });
        }
        // A live loopback listener means the node is healthy; a failed TCP
        // connect means the listener was reclaimed while suspended and the
        // address is permanently stale. Do this outside the manager lock so
        // status()/is_running() from the UI do not block behind the probe and
        // node restart.
        let loopback_alive = node
            .loopback()
            .map(|lb| drp_tailscale::probe_loopback_blocking(&lb.addr))
            .unwrap_or(false);
        if !loopback_alive {
            node.restart()?;
        }
        node.status().map(Into::into).map_err(Into::into)
    }

    /// Close the node and wipe its state directory (sign out of the tailnet).
    pub fn sign_out(&self) -> Result<(), TailscaleErrorFfi> {
        let mut st = self.state.lock().map_err(|_| TailscaleErrorFfi::Failed {
            message: "tailscale manager lock poisoned".into(),
        })?;
        if let Some(node) = st.node.take() {
            let _ = node.close();
        }
        transport::clear_tailscale_node();
        if !st.state_dir.as_os_str().is_empty() && st.state_dir.exists() {
            let _ = std::fs::remove_dir_all(&st.state_dir);
        }
        Ok(())
    }

    /// True when the node is in `Running` state.
    pub fn is_running(&self) -> bool {
        let node = {
            let Ok(st) = self.state.lock() else {
                return false;
            };
            st.node.clone()
        };
        node.and_then(|n| n.status().ok())
            .map(|s| s.backend_state == BackendState::Running)
            .unwrap_or(false)
    }
}
