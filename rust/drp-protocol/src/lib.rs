// SPDX-License-Identifier: Apache-2.0
//! DRP Portal protocol core: RFB 3.3/3.7/3.8 plus the Apple Screen Sharing
//! High Performance extension. Pure — no I/O, no sockets, no clocks.

pub mod apple;
pub mod apple_encodings;
pub mod auth;
pub mod encodings;
pub mod framebuffer;
pub mod handshake;
pub mod media;
pub mod media_options;
pub mod messages;
pub mod record_layer;
pub mod srtp;
pub mod wire;
