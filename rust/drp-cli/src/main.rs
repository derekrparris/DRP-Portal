// SPDX-License-Identifier: Apache-2.0
//! `drp` — headless harness for DRP Portal.
//!
//! Commands:
//!   probe   <host> [--port 5900] [--user U] [--password P]  handshake + auth + print info
//!   capture <host> [--port 5900] [--user U] [--password P] [--frames N] [--out FILE]
//!           connect, decode N framebuffer updates, optionally write the last frame as PPM
//!   bench   <host> ...                                      decode throughput over N frames
//!   record  <host> ... [--out FILE]                         sanitized JSONL trace of session events
//!
//! Transport: `--tailscale` dials through an embedded tsnet node instead of
//! direct TCP (the node state lives in `--ts-state DIR`, default
//! `./tailscale-state`). Login is interactive: if the node is not authorised
//! the CLI prints the login URL and waits (or set `--ts-authkey KEY`).

use std::process::ExitCode;
use std::time::Instant;

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_protocol::framebuffer::Framebuffer;
use drp_session::session::{ConnectOptions, Session, SessionEvent};
use drp_session::transport::{self, TransportKind};
use drp_tailscale::{BackendState, Node, NodeConfig};

struct Args {
    command: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    frames: usize,
    out: Option<String>,
    auth: AuthPreference,
    high_performance: bool,
    adaptive_media: bool,
    resize: Option<(u16, u16)>,
    clipboard: Option<String>,
    tailscale: bool,
    ts_state: String,
    ts_hostname: String,
    ts_authkey: Option<String>,
    ts_control_url: Option<String>,
    ts_login_timeout: u64,
}

fn usage() -> ! {
    eprintln!(
        "usage: drp <probe|capture|bench|record> <host> [--port N] [--user U] [--password P]\n\
         \x20            [--frames N] [--out FILE] [--auth auto|account|vnc]\n\
         \x20            [--high-performance] [--adaptive-media] [--resize WxH]\n\
         \x20            [--clipboard TEXT]\n\
         \x20            [--tailscale] [--ts-state DIR] [--ts-hostname NAME]\n\
         \x20            [--ts-authkey KEY] [--ts-control-url URL] [--ts-login-timeout SECS]"
    );
    std::process::exit(2)
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1);
    let command = it.next().unwrap_or_else(|| usage());
    let host = it.next().unwrap_or_else(|| usage());
    let mut args = Args {
        command,
        host,
        port: 5900,
        username: String::new(),
        password: String::new(),
        frames: 1,
        out: None,
        auth: AuthPreference::Auto,
        high_performance: false,
        adaptive_media: false,
        resize: None,
        clipboard: None,
        tailscale: false,
        ts_state: "tailscale-state".into(),
        ts_hostname: "drp-portal-cli".into(),
        ts_authkey: None,
        ts_control_url: None,
        ts_login_timeout: 600,
    };
    while let Some(flag) = it.next() {
        let mut value = || it.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--port" => args.port = value().parse().unwrap_or_else(|_| usage()),
            "--user" => args.username = value(),
            "--password" => args.password = value(),
            "--frames" => args.frames = value().parse().unwrap_or_else(|_| usage()),
            "--out" => args.out = Some(value()),
            "--high-performance" => args.high_performance = true,
            "--adaptive-media" => args.adaptive_media = true,
            "--resize" => {
                let v = value();
                let (w, h) = v.split_once('x').unwrap_or_else(|| usage());
                args.resize = Some((
                    w.parse().unwrap_or_else(|_| usage()),
                    h.parse().unwrap_or_else(|_| usage()),
                ));
            }
            "--clipboard" => args.clipboard = Some(value()),
            "--tailscale" => args.tailscale = true,
            "--ts-state" => args.ts_state = value(),
            "--ts-hostname" => args.ts_hostname = value(),
            "--ts-authkey" => args.ts_authkey = Some(value()),
            "--ts-control-url" => args.ts_control_url = Some(value()),
            "--ts-login-timeout" => {
                args.ts_login_timeout = value().parse().unwrap_or_else(|_| usage())
            }
            "--auth" => {
                args.auth = match value().as_str() {
                    "auto" => AuthPreference::Auto,
                    "account" => AuthPreference::Account,
                    "vnc" => AuthPreference::VncPassword,
                    _ => usage(),
                }
            }
            other => {
                eprintln!("unknown flag: {other}");
                usage()
            }
        }
    }
    args
}

fn options_from(args: &Args) -> ConnectOptions {
    let mut options = ConnectOptions {
        host: args.host.clone(),
        port: args.port,
        credentials: Credentials {
            username: args.username.clone(),
            password: args.password.clone(),
        },
        auth_preference: args.auth,
        transport: if args.tailscale {
            TransportKind::Tailscale
        } else {
            TransportKind::Tcp
        },
        ..ConnectOptions::default()
    };
    if args.high_performance {
        options.high_performance = true;
    }
    if args.adaptive_media {
        options.high_performance = true;
        options.adaptive_media = true;
    }
    options
}

/// Start the embedded tsnet node and install it as the session transport.
/// Polls `tailscale_status_json`; on an interactive login prints the AuthURL
/// and waits for the user to finish it in a browser.
async fn start_tailscale_node(args: &Args) -> Result<Node, String> {
    let mut config = NodeConfig::new(&args.ts_state, &args.ts_hostname);
    config.control_url = args.ts_control_url.clone();
    config.auth_key = args.ts_authkey.clone();
    let node = Node::new(config).map_err(|e| e.to_string())?;
    if std::env::var_os("DRP_TS_LOG").is_none() {
        let _ = node.set_log_discard();
    }
    node.start().map_err(|e| e.to_string())?;
    transport::set_tailscale_node(node.clone());

    let deadline = Instant::now() + std::time::Duration::from_secs(args.ts_login_timeout);
    let mut printed_url = String::new();
    loop {
        let status = node.status().map_err(|e| e.to_string())?;
        if status.backend_state == BackendState::Running {
            eprintln!(
                "tailscale: node running (hostname {}, ips {})",
                status.hostname,
                status.tailscale_ips.join(", ")
            );
            return Ok(node);
        }
        if !status.auth_url.is_empty() && status.auth_url != printed_url {
            printed_url = status.auth_url.clone();
            eprintln!(
                "tailscale: sign in at {}  (waiting up to {}s)",
                status.auth_url, args.ts_login_timeout
            );
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "tailscale node did not reach Running within {}s (state: {})",
                args.ts_login_timeout, status.backend_state
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Write a framebuffer as a binary PPM (P6) for eyeballing in any image viewer.
/// Returns the number of bytes written.
fn write_ppm(fb: &Framebuffer, path: &str) -> std::io::Result<usize> {
    use std::io::Write;
    let (w, h) = (fb.width(), fb.height());
    let mut out = Vec::with_capacity(w * h * 3 + 32);
    out.extend_from_slice(format!("P6\n{w} {h}\n255\n").as_bytes());
    for px in fb.pixels().chunks_exact(4) {
        out.extend_from_slice(&[px[2], px[1], px[0]]); // BGRA -> RGB
    }
    std::fs::File::create(path)?.write_all(&out)?;
    Ok(out.len())
}

/// Simple content fingerprint of the framebuffer (FNV-1a over BGRA bytes).
fn framebuffer_checksum(fb: &Framebuffer) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in fb.pixels() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Count pixels that are not fully transparent black.
fn non_black_pixels(fb: &Framebuffer) -> usize {
    fb.pixels()
        .chunks_exact(4)
        .filter(|px| px[0] != 0 || px[1] != 0 || px[2] != 0)
        .count()
}

/// Print a one-line summary of the framebuffer (for capture/bench verification).
fn print_frame_stats(fb: &Framebuffer) {
    println!(
        "frame:          {}x{} ({} non-black pixels, checksum {:016x})",
        fb.width(),
        fb.height(),
        non_black_pixels(fb),
        framebuffer_checksum(fb)
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    env_logger::init();
    let mut args = parse_args();
    let options = options_from(&args);

    let _tailscale_node = if args.tailscale {
        match start_tailscale_node(&args).await {
            Ok(node) => Some(node),
            Err(e) => {
                eprintln!("tailscale: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let mut session = match Session::connect(&options).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let info = session.info.clone().expect("info set after connect");
    println!("protocol:      {:?}", info.protocol);
    println!(
        "security type: {} ({})",
        info.security_type as u8,
        info.security_type.name()
    );
    println!("auth method:   {}", info.auth_method.name());
    println!(
        "desktop:       {}x{} \"{}\"",
        info.server.width, info.server.height, info.server.name
    );
    println!(
        "high perf:     {} (apple extended ServerInit: {})",
        session.is_high_performance(),
        info.server.is_apple_extended()
    );

    if let Some(text) = &args.clipboard {
        if let Err(e) = session.client_cut_text(text).await {
            eprintln!("clipboard: {e}");
        } else {
            println!("clipboard:     sent {} char(s)", text.chars().count());
        }
    }

    if args.command == "probe" {
        let _ = session.disconnect().await;
        return ExitCode::SUCCESS;
    }

    if args.command == "record" {
        let path = args.out.clone().unwrap_or_else(|| "drp-trace.jsonl".into());
        let mut file = match std::fs::File::create(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("could not create {path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        use std::io::Write;
        let mut seq = 0u64;
        let mut frames = 0usize;
        while frames < args.frames {
            match session.poll_once().await {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    eprintln!("session error: {e}");
                    break;
                }
            }
            for ev in session.take_events() {
                seq += 1;
                let line = match &ev {
                    SessionEvent::Frame => {
                        frames += 1;
                        format!(
                            "{{\"seq\":{seq},\"kind\":\"frame\",\"w\":{},\"h\":{}}}",
                            session.framebuffer.width(),
                            session.framebuffer.height()
                        )
                    }
                    SessionEvent::Message { kind, bytes } => {
                        format!(
                            "{{\"seq\":{seq},\"kind\":\"message\",\"name\":\"{kind}\",\"bytes\":{bytes}}}"
                        )
                    }
                    SessionEvent::Resize(w, h) => {
                        format!("{{\"seq\":{seq},\"kind\":\"resize\",\"w\":{w},\"h\":{h}}}")
                    }
                    SessionEvent::Bell => format!("{{\"seq\":{seq},\"kind\":\"bell\"}}"),
                    SessionEvent::Clipboard(_) => {
                        format!("{{\"seq\":{seq},\"kind\":\"clipboard\",\"redacted\":true}}")
                    }
                    SessionEvent::State(s) => {
                        format!(
                            "{{\"seq\":{seq},\"kind\":\"state\",\"state\":\"{}\"}}",
                            s.name()
                        )
                    }
                    SessionEvent::Info(_) => {
                        format!("{{\"seq\":{seq},\"kind\":\"info\",\"redacted\":true}}")
                    }
                    SessionEvent::Cursor(c) => {
                        format!(
                            "{{\"seq\":{seq},\"kind\":\"cursor\",\"w\":{},\"h\":{}}}",
                            c.width, c.height
                        )
                    }
                };
                let _ = writeln!(file, "{line}");
            }
        }
        println!("wrote {path} ({seq} events, {frames} frames)");
        let _ = session.disconnect().await;
        return ExitCode::SUCCESS;
    }

    // Adaptive media: prepare the 0x1c offer; it goes out when the Mac names
    // its media ports (0x3f2 message 1). The UDP receivers start as soon as the
    // ports are known.
    if args.adaptive_media {
        let sizes = vec![(
            session.framebuffer.width() as u16,
            session.framebuffer.height() as u16,
        )];
        if let Err(e) = session.start_media(sizes).await {
            eprintln!("adaptive media: {e}");
            return ExitCode::FAILURE;
        }
        println!("media:          adaptive media requested (0x1c offer on ports)");
    }
    let mut media: Option<drp_session::media_session::MediaSession> = None;
    let mut media_started = false;
    let mut video_units = 0usize;
    let mut audio_frames = 0usize;
    let mut keyframes = 0usize;
    let mut media_errors = 0usize;

    let start = Instant::now();
    // Time from the first media video unit, so the rate is not diluted by the
    // negotiation wait (the RFB handshake, ports, 0x1c offer/answer, IDR).
    let mut first_media_frame: Option<Instant> = None;
    let mut frames = 0usize;
    while frames < args.frames {
        if args.adaptive_media {
            // Media events arrive on UDP; poll the RFB socket with a short
            // timeout so the loop keeps draining media events.
            match tokio::time::timeout(
                std::time::Duration::from_millis(20),
                session.next_message_type(),
            )
            .await
            {
                Err(_) => {}
                Ok(Ok(Some(msg_type))) => match session.handle_message(msg_type).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        eprintln!("session error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    eprintln!("session error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            match session.poll_once().await {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    eprintln!("session error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        if args.adaptive_media
            && !media_started
            && let (Some(ports), Some(keys), Some(route)) = (
                session.media_ports,
                session.media_keys(),
                session.media_route(&args.host),
            )
        {
            media_started = true;
            println!(
                "media:          ports audio={} video={}",
                ports.audio, ports.video
            );
            match drp_session::media_session::MediaSession::start(
                drp_session::media_session::MediaSessionConfig {
                    audio_port: ports.audio,
                    video_port: ports.video,
                    audio_local_port: None,
                    video_local_port: None,
                    audio_keys: keys.audio_keys,
                    video_keys: keys.video_keys,
                    route,
                    strips: false,
                },
            )
            .await
            {
                Ok(m) => media = Some(m),
                Err(e) => eprintln!("media receivers: {e}"),
            }
        }
        if let Some(m) = &media {
            for ev in m.drain_events() {
                match ev {
                    drp_session::media_session::MediaEvent::VideoAccessUnit { irap, .. } => {
                        video_units += 1;
                        if irap {
                            keyframes += 1;
                        }
                        // With the media stream preferred the Mac sends no
                        // pixel rectangles; a decoded video access unit is the
                        // frame.
                        first_media_frame.get_or_insert_with(Instant::now);
                        frames += 1;
                    }
                    drp_session::media_session::MediaEvent::AudioFrame { .. } => {
                        audio_frames += 1;
                    }
                    drp_session::media_session::MediaEvent::Error(e) => {
                        media_errors += 1;
                        eprintln!("media error: {e}");
                    }
                    drp_session::media_session::MediaEvent::Stalled(e) => {
                        eprintln!("media stalled: {e} (falling back to the TCP framebuffer)");
                        media = None;
                        media_started = false;
                        args.adaptive_media = false;
                        if let Err(e) = session.fallback_to_framebuffer().await {
                            eprintln!("framebuffer fallback: {e}");
                        }
                    }
                }
            }
        }
        let saw_frame = session
            .take_events()
            .iter()
            .any(|e| matches!(e, SessionEvent::Frame));
        if !args.adaptive_media && saw_frame {
            frames += 1;
            if frames == 1 {
                if let Some((w, h)) = args.resize {
                    println!("resize:         requesting {w}x{h}");
                    if let Err(e) = session.request_resize(w, h).await {
                        eprintln!("resize failed: {e}");
                        return ExitCode::FAILURE;
                    }
                    // Wait for the server's 0x451 layout to confirm the new geometry.
                    let deadline = Instant::now() + std::time::Duration::from_secs(10);
                    let mut applied = None;
                    while Instant::now() < deadline {
                        match session.poll_once().await {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(e) => {
                                eprintln!("session error while waiting for resize: {e}");
                                break;
                            }
                        }
                        for ev in session.take_events() {
                            if let SessionEvent::Resize(nw, nh) = ev {
                                applied = Some((nw, nh));
                            }
                        }
                        if applied.is_some() {
                            break;
                        }
                    }
                    match applied {
                        Some((w, h)) => println!("resize:         server applied {w}x{h}"),
                        None => println!("resize:         no 0x451 layout received within 10s"),
                    }
                }
            }
        }
    }
    let elapsed = start.elapsed();
    // For adaptive media, report the frame rate over the media window only.
    let media_elapsed = first_media_frame.map(|t| t.elapsed()).unwrap_or(elapsed);

    if args.adaptive_media {
        println!(
            "media:          video access units={video_units} (keyframes={keyframes}) audio frames={audio_frames} errors={media_errors}"
        );
        println!(
            "media rate:     {} video frame(s) in {:?} ({:.1} fps)",
            video_units,
            media_elapsed,
            video_units as f64 / media_elapsed.as_secs_f64().max(1e-9)
        );
    }

    print_frame_stats(&session.framebuffer);
    if let Some(path) = &args.out {
        match write_ppm(&session.framebuffer, path) {
            Ok(bytes) => {
                let abs = std::fs::canonicalize(path)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| path.clone());
                println!("wrote {path} ({bytes} bytes) -> {abs}");
            }
            Err(e) => {
                eprintln!("could not write {path}: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if args.command == "bench" {
        let fps = frames as f64 / elapsed.as_secs_f64().max(1e-9);
        println!("{frames} frames in {elapsed:?} ({fps:.1} fps)");
    } else {
        println!("received {frames} frame(s) in {elapsed:?}");
    }

    let _ = session.disconnect().await;
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppm_header_and_payload_are_bgra_to_rgb() {
        let mut fb = Framebuffer::new(2, 1);
        fb.put_pixel(0, 0, [1, 2, 3, 255]); // B,G,R,A
        fb.put_pixel(1, 0, [10, 20, 30, 255]);
        let dir = std::env::temp_dir().join(format!("drp-ppm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("frame.ppm");
        let bytes = write_ppm(&fb, path.to_str().unwrap()).unwrap();
        let data = std::fs::read(&path).unwrap();
        assert_eq!(bytes, data.len());
        assert_eq!(&data[..11], b"P6\n2 1\n255\n");
        assert_eq!(&data[11..], &[3, 2, 1, 30, 20, 10]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checksum_and_non_black_count() {
        let mut fb = Framebuffer::new(2, 1);
        assert_eq!(non_black_pixels(&fb), 0);
        let empty_checksum = framebuffer_checksum(&fb);
        fb.put_pixel(1, 0, [0, 0, 1, 255]); // red only (B=0,G=0,R=1)
        assert_eq!(non_black_pixels(&fb), 1);
        assert_ne!(framebuffer_checksum(&fb), empty_checksum);
    }
}
