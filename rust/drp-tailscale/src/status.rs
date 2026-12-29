// SPDX-License-Identifier: Apache-2.0
//! Parsed view of `tailscale_status_json`.
//!
//! The C API returns the JSON encoding of Go's `ipnstate.Status`. We only
//! decode the fields DRP Portal surfaces (state, auth URL, tailnet IPs,
//! MagicDNS suffix, peers) and ignore the rest, so new upstream fields do not
//! break us.
//!
//! Observed shape (libtailscale 6e39932d, tailscale.com v1.106.3):
//! ```json
//! {
//!   "Version": "...",
//!   "TUN": false,
//!   "BackendState": "NeedsLogin",
//!   "AuthURL": "https://login.tailscale.com/a/...",
//!   "TailscaleIPs": null,
//!   "Self": {"HostName": "...", "DNSName": "", ...},
//!   "Health": [],
//!   "MagicDNSSuffix": "",
//!   "CurrentTailnet": null,
//!   "Peer": null,
//!   ...
//! }
//! ```

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

/// The node's backend state as reported by tsnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendState {
    NoState,
    NeedsLogin,
    NeedsMachineAuth,
    Stopped,
    Starting,
    Running,
    /// A state string this build doesn't know about.
    Other(String),
}

impl BackendState {
    pub fn parse(s: &str) -> Self {
        match s {
            "NoState" => BackendState::NoState,
            "NeedsLogin" => BackendState::NeedsLogin,
            "NeedsMachineAuth" => BackendState::NeedsMachineAuth,
            "Stopped" => BackendState::Stopped,
            "Starting" => BackendState::Starting,
            "Running" => BackendState::Running,
            other => BackendState::Other(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            BackendState::NoState => "NoState",
            BackendState::NeedsLogin => "NeedsLogin",
            BackendState::NeedsMachineAuth => "NeedsMachineAuth",
            BackendState::Stopped => "Stopped",
            BackendState::Starting => "Starting",
            BackendState::Running => "Running",
            BackendState::Other(s) => s,
        }
    }

    pub fn is_running(&self) -> bool {
        matches!(self, BackendState::Running)
    }

    /// True while a login is in progress and an auth URL may be available.
    pub fn needs_login(&self) -> bool {
        matches!(self, BackendState::NeedsLogin)
    }
}

impl fmt::Display for BackendState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One peer on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Stable node ID (may be empty while the peer is offline).
    pub id: String,
    pub hostname: String,
    /// Fully qualified MagicDNS name, trailing dot stripped.
    pub dns_name: String,
    pub os: String,
    pub tailscale_ips: Vec<String>,
    pub online: bool,
}

/// Parsed `ipnstate.Status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub backend_state: BackendState,
    pub auth_url: String,
    pub tailscale_ips: Vec<String>,
    pub magic_dns_suffix: String,
    pub hostname: String,
    pub dns_name: String,
    pub version: String,
    pub health: Vec<String>,
    pub peers: Vec<Peer>,
}

#[derive(Debug, Deserialize)]
struct RawPeer {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "HostName", default)]
    hostname: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Option<Vec<String>>,
    #[serde(rename = "Online", default)]
    online: bool,
}

#[derive(Debug, Deserialize)]
struct RawSelf {
    #[serde(rename = "HostName", default)]
    hostname: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
}

#[derive(Debug, Deserialize)]
struct RawStatus {
    #[serde(rename = "Version", default)]
    version: String,
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "AuthURL", default)]
    auth_url: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Option<Vec<String>>,
    #[serde(rename = "MagicDNSSuffix", default)]
    magic_dns_suffix: String,
    #[serde(rename = "Self", default)]
    me: Option<RawSelf>,
    #[serde(rename = "Health", default)]
    health: Option<Vec<String>>,
    #[serde(rename = "Peer", default)]
    peer: Option<BTreeMap<String, RawPeer>>,
}

/// Parse the JSON string produced by `tailscale_status_json`.
pub fn parse(json: &str) -> Result<Status, serde_json::Error> {
    let raw: RawStatus = serde_json::from_str(json)?;
    let peers = raw
        .peer
        .unwrap_or_default()
        .into_values()
        .map(|p| Peer {
            id: p.id,
            hostname: p.hostname,
            dns_name: p.dns_name.trim_end_matches('.').to_string(),
            os: p.os,
            tailscale_ips: p.tailscale_ips.unwrap_or_default(),
            online: p.online,
        })
        .collect();
    Ok(Status {
        backend_state: BackendState::parse(&raw.backend_state),
        auth_url: raw.auth_url,
        tailscale_ips: raw.tailscale_ips.unwrap_or_default(),
        magic_dns_suffix: raw.magic_dns_suffix,
        hostname: raw
            .me
            .as_ref()
            .map(|s| s.hostname.clone())
            .unwrap_or_default(),
        dns_name: raw
            .me
            .as_ref()
            .map(|s| s.dns_name.trim_end_matches('.').to_string())
            .unwrap_or_default(),
        version: raw.version,
        health: raw.health.unwrap_or_default(),
        peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEEDS_LOGIN: &str = r#"{
        "Version":"1.106.3-dev20261208-g6e39932dd","TUN":false,"BackendState":"NeedsLogin",
        "AuthURL":"https://login.tailscale.com/a/g76fe45bd12933fbc","TailscaleIPs":null,
        "Self":{"ID":"","NodeID":0,"HostName":"Dereks-Mac-Studio.local","DNSName":"","OS":"macOS"},
        "Health":[],"MagicDNSSuffix":"","CurrentTailnet":null,"Peer":null
    }"#;

    const RUNNING: &str = r#"{
        "Version":"1.106.3-dev20261208-g6e39932dd","TUN":false,"BackendState":"Running",
        "AuthURL":"","TailscaleIPs":["100.64.0.5","fd7a:115c:a1e0::5"],
        "Self":{"HostName":"drp-portal-iphone","DNSName":"drp-portal-iphone.tailnet.ts.net."},
        "Health":["something to check"],"MagicDNSSuffix":"tailnet.ts.net",
        "Peer":{
            "nodekey:aaaa":{"ID":"n123","HostName":"mac-studio","DNSName":"mac-studio.tailnet.ts.net.","OS":"macOS","TailscaleIPs":["100.64.0.1"],"Online":true},
            "nodekey:bbbb":{"ID":"n456","HostName":"laptop","DNSName":"laptop.tailnet.ts.net.","OS":"macOS","TailscaleIPs":["100.64.0.2"],"Online":false}
        }
    }"#;

    #[test]
    fn parses_needs_login_with_auth_url() {
        let s = parse(NEEDS_LOGIN).unwrap();
        assert_eq!(s.backend_state, BackendState::NeedsLogin);
        assert!(s.backend_state.needs_login());
        assert!(!s.backend_state.is_running());
        assert_eq!(
            s.auth_url,
            "https://login.tailscale.com/a/g76fe45bd12933fbc"
        );
        assert!(s.tailscale_ips.is_empty());
        assert_eq!(s.hostname, "Dereks-Mac-Studio.local");
        assert!(s.peers.is_empty());
    }

    #[test]
    fn parses_running_with_peers() {
        let s = parse(RUNNING).unwrap();
        assert_eq!(s.backend_state, BackendState::Running);
        assert!(s.backend_state.is_running());
        assert_eq!(s.auth_url, "");
        assert_eq!(s.tailscale_ips, vec!["100.64.0.5", "fd7a:115c:a1e0::5"]);
        assert_eq!(s.magic_dns_suffix, "tailnet.ts.net");
        assert_eq!(s.hostname, "drp-portal-iphone");
        assert_eq!(s.dns_name, "drp-portal-iphone.tailnet.ts.net");
        assert_eq!(s.health, vec!["something to check"]);
        assert_eq!(s.peers.len(), 2);
        let mac = s.peers.iter().find(|p| p.hostname == "mac-studio").unwrap();
        assert_eq!(mac.dns_name, "mac-studio.tailnet.ts.net");
        assert_eq!(mac.tailscale_ips, vec!["100.64.0.1"]);
        assert!(mac.online);
        let laptop = s.peers.iter().find(|p| p.hostname == "laptop").unwrap();
        assert!(!laptop.online);
    }

    #[test]
    fn tolerates_unknown_fields_and_states() {
        let s = parse(r#"{"BackendState":"SomeFutureState","Extra":{"a":1}}"#).unwrap();
        assert_eq!(
            s.backend_state,
            BackendState::Other("SomeFutureState".into())
        );
        assert_eq!(s.backend_state.as_str(), "SomeFutureState");
        assert_eq!(s.auth_url, "");
    }

    #[test]
    fn invalid_json_is_an_error() {
        assert!(parse("not json").is_err());
    }
}
