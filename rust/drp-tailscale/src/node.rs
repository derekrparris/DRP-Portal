// SPDX-License-Identifier: Apache-2.0
//! Safe wrapper over a libtailscale `tailscale` handle (a tsnet node).
//!
//! Lifecycle (ADR-0005):
//! 1. `Node::new(dir, hostname)` allocates a handle and configures it.
//! 2. `start()` calls `tailscale_start` (non-blocking) — never `tailscale_up`,
//!    which blocks for the whole interactive login and deadlocks actors.
//! 3. Poll `status()` (backed by `tailscale_status_json`, which rides tsnet's
//!    in-memory LocalAPI and survives iOS suspension) for `AuthURL` /
//!    `BackendState`.
//! 4. `dial_tcp(host, port)` returns a tokio `UnixStream` over the socketpair
//!    fd from `tailscale_dial`.
//! 5. `loopback()` starts the loopback SOCKS5 + LocalAPI listener (used for
//!    the UDP media path).
//!
//! The handle is a plain `int` and all calls are thread-safe on the Go side
//! (the Go maps are mutex-protected); the wrapper itself is `Send + Sync` and
//! serialises lifecycle transitions (start/close) with a mutex.

use std::ffi::{CStr, CString, c_char, c_int};
use std::fmt;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UnixStream;

use crate::ffi;
use crate::status::{self, Status};

/// Default time to wait for the node to reach `Running` when polling.
pub const DEFAULT_WAIT_RUNNING: Duration = Duration::from_secs(60);

/// Errors from the Tailscale node.
#[derive(Debug, thiserror::Error)]
pub enum TailscaleError {
    #[error("libtailscale: {0}")]
    Lib(String),
    #[error("status json: {0}")]
    Status(String),
    #[error("timed out after {0:?} waiting for Tailscale state {1}")]
    Timeout(Duration, String),
    #[error("node is closed")]
    Closed,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Credentials for the loopback proxy returned by `tailscale_loopback`.
#[derive(Clone)]
pub struct Loopback {
    /// `127.0.0.1:<port>` — SOCKS5 proxy and LocalAPI over HTTP.
    pub addr: String,
    /// SOCKS5 password (username is always `tsnet`).
    pub proxy_cred: String,
    /// Basic-auth password for the `/localapi` HTTP endpoints.
    pub local_api_cred: String,
}

impl fmt::Debug for Loopback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print credentials.
        f.debug_struct("Loopback")
            .field("addr", &self.addr)
            .field("proxy_cred", &"<redacted>")
            .field("local_api_cred", &"<redacted>")
            .finish()
    }
}

/// Configuration for a node.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Persistent state directory (node identity survives restarts).
    pub dir: PathBuf,
    /// Hostname shown in the Tailscale admin console.
    pub hostname: String,
    /// Optional control URL (Headscale / self-hosted control).
    pub control_url: Option<String>,
    /// Optional auth key (advanced / CI path).
    pub auth_key: Option<String>,
    /// Whether the node is ephemeral (removed from the tailnet on disconnect).
    pub ephemeral: bool,
}

impl NodeConfig {
    pub fn new(dir: impl AsRef<Path>, hostname: impl Into<String>) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
            hostname: hostname.into(),
            control_url: None,
            auth_key: None,
            ephemeral: false,
        }
    }
}

struct Inner {
    sd: ffi::Tailscale,
    closed: bool,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if !self.closed {
            // Best-effort close so the Go runtime releases the state-dir lock.
            unsafe {
                ffi::tailscale_close(self.sd);
            }
            self.closed = true;
        }
    }
}

/// A tsnet node. Cheap to clone (shared handle).
#[derive(Clone)]
pub struct Node {
    inner: Arc<Mutex<Inner>>,
    config: NodeConfig,
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("dir", &self.config.dir)
            .field("hostname", &self.config.hostname)
            .finish()
    }
}

fn last_err(sd: ffi::Tailscale) -> String {
    let mut buf = [0 as c_char; 1024];
    unsafe {
        ffi::tailscale_errmsg(sd, buf.as_mut_ptr(), buf.len());
        let c = CStr::from_ptr(buf.as_ptr());
        let msg = c.to_string_lossy().into_owned();
        if msg.is_empty() {
            "unknown error".to_string()
        } else {
            msg
        }
    }
}

fn cstring(s: &str) -> Result<CString, TailscaleError> {
    CString::new(s).map_err(|_| TailscaleError::Lib("string contains a NUL byte".into()))
}

/// Check a C return code: 0 = ok, anything else = `TailscaleError::Lib(errmsg)`.
fn check(sd: ffi::Tailscale, rc: c_int, what: &str) -> Result<(), TailscaleError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(TailscaleError::Lib(format!("{what}: {}", last_err(sd))))
    }
}

impl Node {
    /// Allocate a node handle and apply the configuration. Does not connect
    /// until [`Node::start`] is called.
    pub fn new(config: NodeConfig) -> Result<Self, TailscaleError> {
        let sd = unsafe { ffi::tailscale_new() };
        let node = Self {
            inner: Arc::new(Mutex::new(Inner { sd, closed: false })),
            config: config.clone(),
        };
        node.configure(&config)?;
        Ok(node)
    }

    fn configure(&self, config: &NodeConfig) -> Result<(), TailscaleError> {
        let sd = self.handle()?;
        let dir = cstring(&config.dir.to_string_lossy())?;
        check(
            sd,
            unsafe { ffi::tailscale_set_dir(sd, dir.as_ptr()) },
            "set_dir",
        )?;
        if !config.hostname.is_empty() {
            let hostname = cstring(&config.hostname)?;
            check(
                sd,
                unsafe { ffi::tailscale_set_hostname(sd, hostname.as_ptr()) },
                "set_hostname",
            )?;
        }
        if let Some(url) = &config.control_url {
            let url = cstring(url)?;
            check(
                sd,
                unsafe { ffi::tailscale_set_control_url(sd, url.as_ptr()) },
                "set_control_url",
            )?;
        }
        if let Some(key) = &config.auth_key {
            let key = cstring(key)?;
            check(
                sd,
                unsafe { ffi::tailscale_set_authkey(sd, key.as_ptr()) },
                "set_authkey",
            )?;
        }
        if config.ephemeral {
            check(
                sd,
                unsafe { ffi::tailscale_set_ephemeral(sd, 1) },
                "set_ephemeral",
            )?;
        }
        Ok(())
    }

    /// Discard all tsnet logging (`tailscale_set_logfd(-1)`).
    pub fn set_log_discard(&self) -> Result<(), TailscaleError> {
        let sd = self.handle()?;
        check(sd, unsafe { ffi::tailscale_set_logfd(sd, -1) }, "set_logfd")
    }

    /// Direct tsnet logs to an already-open file descriptor.
    pub fn set_log_fd(&self, fd: c_int) -> Result<(), TailscaleError> {
        let sd = self.handle()?;
        check(sd, unsafe { ffi::tailscale_set_logfd(sd, fd) }, "set_logfd")
    }

    /// Current configuration.
    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    /// Start the node (non-blocking). Begins the login flow if needed.
    pub fn start(&self) -> Result<(), TailscaleError> {
        let sd = self.handle()?;
        check(sd, unsafe { ffi::tailscale_start(sd) }, "start")
    }

    /// Read the current status from `tailscale_status_json`.
    ///
    /// Note: `tailscale_status_json` allocates the JSON with `malloc`; we
    /// copy it and free it with `libc::free`.
    pub fn status(&self) -> Result<Status, TailscaleError> {
        let sd = self.handle()?;
        let mut ptr: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { ffi::tailscale_status_json(sd, &mut ptr) };
        if rc != 0 {
            return Err(TailscaleError::Lib(format!(
                "status_json: {}",
                last_err(sd)
            )));
        }
        if ptr.is_null() {
            return Err(TailscaleError::Lib(
                "status_json: libtailscale returned a null string".into(),
            ));
        }
        let json = unsafe {
            let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            libc::free(ptr.cast());
            s
        };
        status::parse(&json).map_err(|e| TailscaleError::Status(e.to_string()))
    }

    /// Poll `status()` until `BackendState == Running`, or `timeout` elapses.
    pub fn wait_running(&self, timeout: Duration) -> Result<Status, TailscaleError> {
        let deadline = Instant::now() + timeout;
        loop {
            let st = self.status()?;
            if st.backend_state.is_running() {
                return Ok(st);
            }
            if Instant::now() >= deadline {
                return Err(TailscaleError::Timeout(
                    timeout,
                    st.backend_state.to_string(),
                ));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// The node's tailnet IPs as returned by `tailscale_getips`
    /// (empty when not yet assigned).
    pub fn ips(&self) -> Result<Vec<String>, TailscaleError> {
        let sd = self.handle()?;
        let mut buf = [0 as c_char; 256];
        let rc = unsafe { ffi::tailscale_getips(sd, buf.as_mut_ptr(), buf.len()) };
        if rc != 0 && rc != libc::ERANGE {
            return Err(TailscaleError::Lib(format!("getips: {}", last_err(sd))));
        }
        let s = unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() };
        Ok(s.split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty() && *p != "<nil>")
            .map(str::to_string)
            .collect())
    }

    /// Dial `host:port` over the tailnet (`tailscale_dial`).
    ///
    /// Returns a tokio `UnixStream` wrapping the socketpair fd the Go side
    /// bridges to the tailnet TCP connection. The dial itself is blocking
    /// (it may wait for DNS and path discovery), so it runs on the blocking
    /// pool.
    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<UnixStream, TailscaleError> {
        let sd = self.handle()?;
        let network = cstring("tcp")?;
        let addr = cstring(&format!("{host}:{port}"))?;
        let fd = tokio::task::spawn_blocking(move || -> Result<OwnedFd, TailscaleError> {
            let mut conn: ffi::TailscaleConn = -1;
            let rc = unsafe { ffi::tailscale_dial(sd, network.as_ptr(), addr.as_ptr(), &mut conn) };
            if rc != 0 {
                return Err(TailscaleError::Lib(format!("dial: {}", last_err(sd))));
            }
            if conn < 0 {
                return Err(TailscaleError::Lib(
                    "dial: libtailscale returned an invalid fd".into(),
                ));
            }
            // SAFETY: tailscale_dial returned a fresh, owned socketpair fd.
            Ok(unsafe { OwnedFd::from_raw_fd(conn) })
        })
        .await
        .map_err(|e| TailscaleError::Lib(format!("dial task: {e}")))??;

        let std_stream = std::os::unix::net::UnixStream::from(fd);
        std_stream.set_nonblocking(true)?;
        Ok(UnixStream::from_std(std_stream)?)
    }

    /// Start (or fetch) the loopback SOCKS5 + LocalAPI listener.
    ///
    /// The listener is a TCP socket on 127.0.0.1 that can be reclaimed by the
    /// OS while the app is suspended (ADR-0005). Use the probe in
    /// `drp-tailscale` on foreground and restart the node if it is stale.
    pub fn loopback(&self) -> Result<Loopback, TailscaleError> {
        let sd = self.handle()?;
        let mut addr = [0 as c_char; 256];
        let mut proxy = [0 as c_char; 33];
        let mut local = [0 as c_char; 33];
        check(
            sd,
            unsafe {
                ffi::tailscale_loopback(
                    sd,
                    addr.as_mut_ptr(),
                    addr.len(),
                    proxy.as_mut_ptr(),
                    local.as_mut_ptr(),
                )
            },
            "loopback",
        )?;
        let s =
            |buf: &[c_char]| unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() };
        Ok(Loopback {
            addr: s(&addr),
            proxy_cred: s(&proxy),
            local_api_cred: s(&local),
        })
    }

    /// Listen on the tailnet (`tailscale_listen`), returning the listener fd.
    ///
    /// `network` is `"tcp"` or `"udp"`; `addr` is `":port"` or `"ip:port"`.
    /// The returned fd is a socketpair end: accept connections with
    /// [`Node::accept`] and close it with `std::os::fd::OwnedFd`.
    pub fn listen(&self, network: &str, addr: &str) -> Result<OwnedFd, TailscaleError> {
        let sd = self.handle()?;
        let network = cstring(network)?;
        let addr = cstring(addr)?;
        let mut listener: ffi::TailscaleListener = -1;
        check(
            sd,
            unsafe { ffi::tailscale_listen(sd, network.as_ptr(), addr.as_ptr(), &mut listener) },
            "listen",
        )?;
        if listener < 0 {
            return Err(TailscaleError::Lib(
                "listen: libtailscale returned an invalid fd".into(),
            ));
        }
        // SAFETY: tailscale_listen returned a fresh, owned listener fd.
        Ok(unsafe { OwnedFd::from_raw_fd(listener) })
    }

    /// Accept a connection on a listener fd from [`Node::listen`]
    /// (`tailscale_accept`). Blocking; run it on a blocking pool.
    pub fn accept(&self, listener: &OwnedFd) -> Result<OwnedFd, TailscaleError> {
        use std::os::fd::AsRawFd;
        let sd = self.handle()?;
        let mut conn: ffi::TailscaleConn = -1;
        check(
            sd,
            unsafe { ffi::tailscale_accept(listener.as_raw_fd(), &mut conn) },
            "accept",
        )?;
        if conn < 0 {
            return Err(TailscaleError::Lib(
                "accept: libtailscale returned an invalid fd".into(),
            ));
        }
        // SAFETY: tailscale_accept returned a fresh, owned connection fd.
        Ok(unsafe { OwnedFd::from_raw_fd(conn) })
    }

    /// Close the current handle and start a fresh one from the same
    /// configuration. Identity persists in the state dir, so the node comes
    /// back Running with the same tailnet IP without re-login.
    ///
    /// Used on foreground when the loopback listener was reclaimed while the
    /// app was suspended (ADR-0005).
    pub fn restart(&self) -> Result<(), TailscaleError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| TailscaleError::Lib("node lock poisoned".into()))?;
        if !inner.closed {
            let _ = unsafe { ffi::tailscale_close(inner.sd) };
        }
        let sd = unsafe { ffi::tailscale_new() };
        inner.sd = sd;
        inner.closed = false;
        drop(inner);
        self.configure(&self.config)?;
        self.start()
    }

    /// Close the node. Subsequent calls fail with [`TailscaleError::Closed`].
    pub fn close(&self) -> Result<(), TailscaleError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| TailscaleError::Lib("node lock poisoned".into()))?;
        if inner.closed {
            return Ok(());
        }
        let sd = inner.sd;
        inner.closed = true;
        check(sd, unsafe { ffi::tailscale_close(sd) }, "close")
    }

    /// True after [`Node::close`] (or drop).
    pub fn is_closed(&self) -> bool {
        self.inner.lock().map(|i| i.closed).unwrap_or(true)
    }

    fn handle(&self) -> Result<ffi::Tailscale, TailscaleError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| TailscaleError::Lib("node lock poisoned".into()))?;
        if inner.closed {
            Err(TailscaleError::Closed)
        } else {
            Ok(inner.sd)
        }
    }

    /// The raw C handle (for helper modules such as [`crate::packet`]).
    pub fn raw_handle(&self) -> Result<ffi::Tailscale, TailscaleError> {
        self.handle()
    }

    /// The last libtailscale error message for this node.
    pub fn last_error(&self) -> String {
        match self.handle() {
            Ok(sd) => last_err(sd),
            Err(e) => e.to_string(),
        }
    }
}
