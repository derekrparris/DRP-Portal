// SPDX-License-Identifier: Apache-2.0
//! Raw `extern "C"` declarations for the libtailscale C API.
//!
//! These mirror `apple/Packages/DRPTailscale/Sources/TailscaleFFI/include/tailscale.h`
//! (the public wrapper header of tailscale/libtailscale). Only the functions
//! DRP Portal uses are declared.
//!
//! The handle types are plain `int` (a `tailscale` / `tailscale_conn` in C).
//! A connection returned by `tailscale_dial` is an `AF_LOCAL/SOCK_STREAM`
//! socketpair fd: read/write/close it like a file descriptor.

use std::ffi::{c_char, c_int};

/// `typedef int tailscale` — a handle onto a tsnet server.
pub type Tailscale = c_int;
/// `typedef int tailscale_conn` — a connected fd (socketpair end).
pub type TailscaleConn = c_int;
/// `typedef int tailscale_listener` — a listener fd.
pub type TailscaleListener = c_int;

unsafe extern "C" {
    pub fn tailscale_new() -> Tailscale;
    pub fn tailscale_start(sd: Tailscale) -> c_int;
    pub fn tailscale_up(sd: Tailscale) -> c_int;
    pub fn tailscale_close(sd: Tailscale) -> c_int;

    pub fn tailscale_set_dir(sd: Tailscale, dir: *const c_char) -> c_int;
    pub fn tailscale_set_hostname(sd: Tailscale, hostname: *const c_char) -> c_int;
    pub fn tailscale_set_authkey(sd: Tailscale, authkey: *const c_char) -> c_int;
    pub fn tailscale_set_control_url(sd: Tailscale, control_url: *const c_char) -> c_int;
    pub fn tailscale_set_ephemeral(sd: Tailscale, ephemeral: c_int) -> c_int;
    pub fn tailscale_set_logfd(sd: Tailscale, fd: c_int) -> c_int;

    pub fn tailscale_getips(sd: Tailscale, buf: *mut c_char, buflen: usize) -> c_int;
    pub fn tailscale_dial(
        sd: Tailscale,
        network: *const c_char,
        addr: *const c_char,
        conn_out: *mut TailscaleConn,
    ) -> c_int;
    pub fn tailscale_listen(
        sd: Tailscale,
        network: *const c_char,
        addr: *const c_char,
        listener_out: *mut TailscaleListener,
    ) -> c_int;
    pub fn tailscale_accept(listener: TailscaleListener, conn_out: *mut TailscaleConn) -> c_int;
    pub fn tailscale_getremoteaddr(
        l: TailscaleListener,
        conn: TailscaleConn,
        buf: *mut c_char,
        buflen: usize,
    ) -> c_int;

    pub fn tailscale_loopback(
        sd: Tailscale,
        addr_out: *mut c_char,
        addrlen: usize,
        proxy_cred_out: *mut c_char,
        local_api_cred_out: *mut c_char,
    ) -> c_int;

    /// DRP Portal patch: bind a UDP port in the tsnet userspace netstack and
    /// get a socketpair fd for framed datagrams (see
    /// scripts/libtailscale-patches/udp_packet.go).
    pub fn tailscale_listen_packet(
        sd: Tailscale,
        network: *const c_char,
        addr: *const c_char,
        conn_out: *mut TailscaleConn,
    ) -> c_int;

    pub fn tailscale_status_json(sd: Tailscale, json_out: *mut *mut c_char) -> c_int;
    pub fn tailscale_errmsg(sd: Tailscale, buf: *mut c_char, buflen: usize) -> c_int;
}
