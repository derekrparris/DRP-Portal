// SPDX-License-Identifier: Apache-2.0
//! `drp` — headless harness for DRP Portal.
//!
//! Commands:
//!   probe   <host> [--port 5900] [--user U] [--password P]  handshake + auth + print info
//!   capture <host> [--port 5900] [--user U] [--password P] [--frames N] [--out FILE]
//!           connect, decode N framebuffer updates, optionally write the last frame as PPM
//!   bench   <host> ...                                      decode throughput over N frames
//!   record  <host> ... [--out FILE]                         sanitized JSONL trace of session events

use std::process::ExitCode;
use std::time::Instant;

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_protocol::framebuffer::Framebuffer;
use drp_session::session::{ConnectOptions, Session, SessionEvent};
use drp_session::transport::TransportKind;

struct Args {
    command: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    frames: usize,
    out: Option<String>,
    auth: AuthPreference,
}

fn usage() -> ! {
    eprintln!(
        "usage: drp <probe|capture|bench> <host> [--port N] [--user U] [--password P]\n\
         \x20            [--frames N] [--out FILE] [--auth auto|account|vnc]"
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
    };
    while let Some(flag) = it.next() {
        let mut value = || it.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--port" => args.port = value().parse().unwrap_or_else(|_| usage()),
            "--user" => args.username = value(),
            "--password" => args.password = value(),
            "--frames" => args.frames = value().parse().unwrap_or_else(|_| usage()),
            "--out" => args.out = Some(value()),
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
    ConnectOptions {
        host: args.host.clone(),
        port: args.port,
        credentials: Credentials {
            username: args.username.clone(),
            password: args.password.clone(),
        },
        auth_preference: args.auth,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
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
