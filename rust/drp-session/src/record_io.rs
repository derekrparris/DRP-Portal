// SPDX-License-Identifier: Apache-2.0
//! Async `AsyncRead`/`AsyncWrite` adapters over the Apple record layer.
//!
//! The session's byte-stream code (`read_u8`, `read_exact`, `write_all`) is
//! unchanged after the record layer activates: the reader peels records off
//! and yields the concatenation of their bodies, and the writer buffers each
//! complete message and encrypts it into one or more records on flush.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use drp_protocol::record_layer::RecordLayer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The largest record we will accept (the `u16` length prefix bounds it).
const MAX_RECORD: usize = 65535;

/// Yields a leftover plaintext buffer first, then the inner stream.
///
/// The session's read buffer may already hold bytes that arrived in the same
/// TCP segment as the `0x44f` rekey (the start of the first record). Those
/// must feed the record reader before the socket.
pub struct PrefixReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixReader<R> {
    pub fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

/// Reads a record-layer stream and yields the concatenation of record bodies.
pub struct RecordReader<R> {
    inner: R,
    layer: Arc<Mutex<RecordLayer>>,
    /// Raw bytes read from `inner` not yet consumed by a record.
    raw: Vec<u8>,
    raw_pos: usize,
    /// Decrypted body bytes pending delivery.
    body: Vec<u8>,
    body_pos: usize,
    failed: bool,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    pub fn new(inner: R, layer: Arc<Mutex<RecordLayer>>) -> Self {
        Self {
            inner,
            layer,
            raw: Vec::new(),
            raw_pos: 0,
            body: Vec::new(),
            body_pos: 0,
            failed: false,
        }
    }

    fn io_error(msg: String) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for RecordReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(Self::io_error(
                "record layer: reader is in a failed state".into(),
            )));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut scratch = [0u8; 16 * 1024];
        loop {
            // 1. Deliver any decrypted body bytes first.
            if this.body_pos < this.body.len() {
                let n = (this.body.len() - this.body_pos).min(buf.remaining());
                buf.put_slice(&this.body[this.body_pos..this.body_pos + n]);
                this.body_pos += n;
                if this.body_pos == this.body.len() {
                    this.body.clear();
                    this.body_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // 2. Do we have a whole record in `raw`?
            let avail = &this.raw[this.raw_pos..];
            if avail.len() >= 2 {
                let len = u16::from_be_bytes([avail[0], avail[1]]) as usize;
                if len == 0 || len % 16 != 0 {
                    this.failed = true;
                    return Poll::Ready(Err(Self::io_error(format!(
                        "record layer: ciphertext length {len} is not a positive multiple of 16"
                    ))));
                }
                if avail.len() >= 2 + len {
                    let ciphertext = &avail[2..2 + len];
                    let decrypted = {
                        let mut layer = this
                            .layer
                            .lock()
                            .map_err(|_| Self::io_error("record layer lock poisoned".into()))?;
                        layer.decrypt(ciphertext)
                    };
                    this.raw_pos += 2 + len;
                    if this.raw_pos == this.raw.len() {
                        this.raw.clear();
                        this.raw_pos = 0;
                    }
                    match decrypted {
                        Ok(body) => {
                            this.body = body;
                            this.body_pos = 0;
                            continue;
                        }
                        Err(e) => {
                            this.failed = true;
                            return Poll::Ready(Err(Self::io_error(e.to_string())));
                        }
                    }
                }
            }

            // 3. Need more raw bytes from the inner stream.
            let mut readbuf = ReadBuf::new(&mut scratch);
            match ready!(Pin::new(&mut this.inner).poll_read(cx, &mut readbuf)) {
                Ok(()) => {
                    let n = readbuf.filled().len();
                    if n == 0 {
                        // EOF. Clean only if no partial record is buffered.
                        if this.raw_pos == this.raw.len() {
                            return Poll::Ready(Ok(()));
                        }
                        this.failed = true;
                        return Poll::Ready(Err(Self::io_error(
                            "record layer: connection closed mid-record".into(),
                        )));
                    }
                    this.raw.extend_from_slice(readbuf.filled());
                    if this.raw.len() - this.raw_pos > MAX_RECORD + 2 {
                        this.failed = true;
                        return Poll::Ready(Err(Self::io_error(
                            "record layer: record exceeds the u16 length limit".into(),
                        )));
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

/// Buffers complete messages and encrypts them into records on flush.
pub struct RecordWriter<W> {
    inner: W,
    layer: Arc<Mutex<RecordLayer>>,
    /// Message bytes accumulated by `poll_write`, encrypted on flush.
    buf: Vec<u8>,
    /// Encrypted bytes pending delivery to `inner`.
    out: Vec<u8>,
    out_pos: usize,
}

impl<W: AsyncWrite + Unpin> RecordWriter<W> {
    pub fn new(inner: W, layer: Arc<Mutex<RecordLayer>>) -> Self {
        Self {
            inner,
            layer,
            buf: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for RecordWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.buf.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Encrypt the buffered message into records.
        if !this.buf.is_empty() {
            let encrypted = {
                let mut layer = this
                    .layer
                    .lock()
                    .map_err(|_| io::Error::other("record layer lock poisoned"))?;
                layer.encrypt_message(&this.buf)
            };
            this.buf.clear();
            this.out.extend_from_slice(&encrypted);
        }
        // Drain pending output.
        while this.out_pos < this.out.len() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.out[this.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "record layer: inner writer accepted no bytes",
                )));
            }
            this.out_pos += n;
        }
        this.out.clear();
        this.out_pos = 0;
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(Pin::new(&mut *this).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn prefix_reader_yields_prefix_then_inner() {
        let mut r = PrefixReader::new(b"hello ".to_vec(), &b"world"[..]);
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");
    }

    #[tokio::test]
    async fn record_roundtrip_through_adapters() {
        let wrap = [0x11u8; 16];
        let key = [0x22u8; 16];
        let iv = [0x33u8; 16];
        let rekey = drp_protocol::record_layer::Rekey {
            generation: 1,
            encrypted_key: drp_protocol::record_layer::ecb_encrypt_block(&wrap, &key),
            encrypted_iv: drp_protocol::record_layer::ecb_encrypt_block(&wrap, &iv),
        }
        .encode();
        let mut client_layer = RecordLayer::new(wrap);
        client_layer.apply_rekey(&rekey).unwrap();
        let mut server_layer = RecordLayer::new(wrap);
        server_layer.apply_rekey(&rekey).unwrap();

        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let client_layer = Arc::new(Mutex::new(client_layer));
        let server_layer = Arc::new(Mutex::new(server_layer));

        let mut writer = RecordWriter::new(&mut client_io, Arc::clone(&client_layer));
        let mut reader = RecordReader::new(server_io, Arc::clone(&server_layer));

        // Write two messages (each flushed → one record).
        use tokio::io::AsyncWriteExt;
        writer.write_all(b"first message").await.unwrap();
        writer.flush().await.unwrap();
        writer.write_all(b"second").await.unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();

        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"first messagesecond");
        assert_eq!(client_layer.lock().unwrap().sequences().0, 2);
        assert_eq!(server_layer.lock().unwrap().sequences().1, 2);
    }
}
