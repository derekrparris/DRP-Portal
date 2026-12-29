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
use drp_protocol::messages::encoding;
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
         \x20            [--high-performance] [--tailscale] [--ts-state DIR]\n\
         \x20            [--ts-hostname NAME] [--ts-authkey KEY] [--ts-control-url URL]\n\
         \x20            [--ts-login-timeout SECS]"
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
        options.encodings = vec![
            encoding::APPLE_ZLIB_16BIT,
            encoding::APPLE_ZLIB_8BIT,
            encoding::APPLE_ZLIB_4BIT,
            encoding::ZRLE,
            encoding::RAW,
            encoding::DESKTOP_SIZE,
            encoding::CURSOR,
            encoding::APPLE_CURSOR,
            encoding::APPLE_DISPLAY_LAYOUT,
            encoding::APPLE_VENDOR_KEYSYMS,
            encoding::APPLE_KEYBOARD_SOURCE,
            encoding::APPLE_DEVICE_INFO,
            encoding::APPLE_CURSOR_POS,
            encoding::APPLE_DISPLAY_INFO,
            encoding::APPLE_MEDIA_ANNOUNCE,
        ];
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
fn write_ppm(fb: &Framebuffer, path: &str) -> std::io::Result<()> {
    use std::io::Write;
    let (w, h) = (fb.width(), fb.height());
    let mut out = Vec::with_capacity(w * h * 3 + 32);
    out.extend_from_slice(format!("P6\n{w} {h}\n255\n").as_bytes());
    for px in fb.pixels().chunks_exact(4) {
        out.extend_from_slice(&[px[2], px[1], px[0]]); // BGRA -> RGB
    }
    std::fs::File::create(path)?.write_all(&out)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    env_logger::init();
    let args = parse_args();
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

    let start = Instant::now();
    let mut frames = 0usize;
    while frames < args.frames {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                eprintln!("session error: {e}");
                return ExitCode::FAILURE;
            }
        }
        if session
            .take_events()
            .iter()
            .any(|e| matches!(e, SessionEvent::Frame))
        {
            frames += 1;
        }
    }
    let elapsed = start.elapsed();

    if let Some(path) = &args.out {
        if let Err(e) = write_ppm(&session.framebuffer, path) {
            eprintln!("could not write {path}: {e}");
            return ExitCode::FAILURE;
        }
        println!("wrote {path}");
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
