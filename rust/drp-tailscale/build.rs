// SPDX-License-Identifier: Apache-2.0
//! Links the libtailscale Go c-archive into drp-tailscale.
//!
//! The archive is built by `scripts/build-tailscale.sh` into
//! `apple/Packages/DRPTailscale/Binaries/Tailscale.xcframework`. The slice is
//! picked from the Rust target triple (device / simulator / macOS) and linked
//! together with the two Apple frameworks the Go runtime references
//! (Foundation for CoreFoundation, Security for the keychain/certificate code).

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("drp-tailscale lives in rust/drp-tailscale");
    let xcfw = root
        .join("apple")
        .join("Packages")
        .join("DRPTailscale")
        .join("Binaries")
        .join("Tailscale.xcframework");

    let target = env::var("TARGET").unwrap();
    // Rust's x86_64-apple-ios target is the iOS *simulator* (target_abi="sim"),
    // as is aarch64-apple-ios-sim. Only aarch64-apple-ios is a device build.
    let is_sim = target.contains("ios-sim") || target == "x86_64-apple-ios";
    let slice = if is_sim {
        "ios-arm64_x86_64-simulator"
    } else if target.contains("ios") {
        "ios-arm64"
    } else if target.contains("apple-darwin") {
        "macos-arm64"
    } else {
        panic!("drp-tailscale: unsupported target {target}; only Apple targets are built");
    };

    let slice_dir = xcfw.join(slice);
    if !slice_dir.is_dir() {
        panic!(
            "drp-tailscale: {} not found.\n\
             Build the Tailscale xcframework first: bash scripts/build-tailscale.sh",
            slice_dir.display()
        );
    }
    let archive = find_archive(&slice_dir).unwrap_or_else(|| {
        panic!(
            "drp-tailscale: no libtailscale*.a in {}",
            slice_dir.display()
        )
    });

    // The simulator slice is a fat (arm64 + x86_64) archive. rustc cannot
    // bundle a fat archive into a staticlib ("Unsupported archive
    // identifier"), so extract the thin archive for the Rust target arch into
    // OUT_DIR and link that.
    let rust_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let lipo_arch = match rust_arch.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => panic!("drp-tailscale: unsupported arch {other}"),
    };
    let link_dir = PathBuf::from(env::var("OUT_DIR").unwrap()).join("tailscale");
    std::fs::create_dir_all(&link_dir).expect("create OUT_DIR/tailscale");
    let thin = link_dir.join("libtailscale.a");
    // A thin archive is linked as-is; a fat one (the simulator slice) must be
    // thinned to the Rust target architecture.
    let info = std::process::Command::new("lipo")
        .arg("-info")
        .arg(&archive)
        .output()
        .expect("run lipo -info");
    let info_text = String::from_utf8_lossy(&info.stdout);
    if info_text.contains("Architectures in the fat file") {
        let out = std::process::Command::new("lipo")
            .arg(&archive)
            .arg("-thin")
            .arg(lipo_arch)
            .arg("-output")
            .arg(&thin)
            .output()
            .expect("run lipo");
        if !out.status.success() {
            panic!(
                "drp-tailscale: lipo -thin {lipo_arch} {} failed: {}",
                archive.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    } else {
        std::fs::copy(&archive, &thin).expect("copy thin archive");
    }

    println!("cargo:rerun-if-changed={}", xcfw.display());
    println!("cargo:rerun-if-changed={}", archive.display());
    println!("cargo:rustc-link-search=native={}", link_dir.display());
    println!("cargo:rustc-link-lib=static=tailscale");
    if target.contains("apple-darwin") || target.contains("ios") {
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=Security");
    }
    if target.contains("apple-darwin") {
        // macOS posture checks reference IOKit when built with cgo.
        println!("cargo:rustc-link-lib=framework=IOKit");
        println!("cargo:rustc-link-lib=resolv");
    }
}

fn find_archive(dir: &std::path::Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("a")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("libtailscale"))
        })
}
