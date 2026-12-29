// SPDX-License-Identifier: Apache-2.0
//! Regression: the Apple RSA-SRP (type 33) selector byte must be sent exactly
//! once, as the first byte of the 15-byte RSA1 init message.
//!
//! Sending the selector separately and then a 15-byte message that also starts
//! with 0x21 makes the server read `21 00 00 00` as the RSA1 message length
//! when the two writes coalesce into one TCP segment (`messageResult -2`).

use std::time::Duration;

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_session::session::{ConnectOptions, Session};
use drp_session::transport::TransportKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn type33_selector_is_sent_once_as_part_of_rsa1_init() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"RFB 003.889\n").await.unwrap();
        let mut banner = [0u8; 12];
        sock.read_exact(&mut banner).await.unwrap();
        // Offer only type 33 so the client must select it.
        sock.write_all(&[1u8, 33]).await.unwrap();
        // Read the selector + RSA1 init. The server reads what is available:
        // the first byte is the selector (0x21), the next 4 bytes the length
        // (10), then 10 bytes of RSA1 init.
        let mut first = [0u8; 1];
        sock.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], 0x21, "selector byte");
        let mut len = [0u8; 4];
        sock.read_exact(&mut len).await.unwrap();
        assert_eq!(
            u32::from_be_bytes(len),
            10,
            "RSA1 init length must be 10 (no second selector byte)"
        );
        let mut init = [0u8; 10];
        sock.read_exact(&mut init).await.unwrap();
        assert_eq!(&init[0..2], &0x0100u16.to_be_bytes());
        assert_eq!(&init[2..6], b"RSA1");
        // Close: the test only checks the bytes on the wire.
    });

    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let err = Session::connect(&options)
        .await
        .err()
        .expect("server closes");
    // The server closed after reading the init.
    let _ = err;
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("server task timed out")
        .expect("server task");
}
