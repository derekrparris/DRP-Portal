// SPDX-License-Identifier: Apache-2.0
//! Transport abstraction: direct TCP, tailnet TCP, SOCKS5 UDP (media only).

use std::io;

/// A byte stream to the remote host (RFB control channel).
pub trait Transport: Send {
    fn connect(&mut self, host: &str, port: u16) -> io::Result<()>;
}
