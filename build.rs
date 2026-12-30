use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=src/touch_id.swift");
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rerun-if-env-changed=SDKROOT");
    if env::var("CARGO_CFG_TARGET_OS")? != "macos" {
        return Ok(());
    }

    // Use the Cargo target, even on an Apple Silicon runner building for Intel.
    let target = match env::var("CARGO_CFG_TARGET_ARCH")?.as_str() {
        "aarch64" => "arm64-apple-macosx11.0",
        "x86_64" => "x86_64-apple-macosx10.15",
        arch => return Err(format!("Unsupported Mac architecture: {arch}").into()),
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("Missing OUT_DIR")?);
    let status = Command::new("xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-target",
            target,
            "-O",
            "-parse-as-library",
            "-emit-library",
            "-static",
            "src/touch_id.swift",
            "-o",
        ])
        .arg(out.join("libtouch_id.a"))
        .status()?;
    if !status.success() {
        return Err("Building Touch ID support requires Swift and the macOS 14+ SDK".into());
    }
    let sdk = Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()?;
    if !sdk.status.success() {
        return Err("Could not locate macOS SDK".into());
    }
    println!("cargo:rustc-link-search=native={}", out.display());
    println!(
        "cargo:rustc-link-search=native={}/usr/lib/swift",
        String::from_utf8(sdk.stdout)?.trim()
    );
    // swiftc normally adds these back-deployment libraries at link time.
    // Here rustc drives the final link.
    let swiftc = Command::new("xcrun").args(["--find", "swiftc"]).output()?;
    let path = PathBuf::from(String::from_utf8(swiftc.stdout)?.trim());
    let toolchain = path.ancestors().nth(2).ok_or("Missing Swift toolchain")?;
    println!(
        "cargo:rustc-link-search=native={}/lib/swift/macosx",
        toolchain.display()
    );
    println!("cargo:rustc-link-lib=static=touch_id");
    Ok(())
}
