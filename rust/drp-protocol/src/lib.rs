// SPDX-License-Identifier: Apache-2.0
//! DRP Portal protocol core: RFB 3.3/3.7/3.8 plus the Apple Screen Sharing
//! High Performance extension. Pure — no I/O, no sockets, no clocks.

pub mod auth;
pub mod handshake;
pub mod wire;
