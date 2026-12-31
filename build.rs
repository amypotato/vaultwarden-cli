use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn deployment_target(minimum: (u16, u16)) -> Result<String, Box<dyn std::error::Error>> {
    let default = format!("{}.{}", minimum.0, minimum.1);
    let version = match env::var("MACOSX_DEPLOYMENT_TARGET") {
        Ok(version) => version,
        Err(env::VarError::NotPresent) => return Ok(default),
        Err(err) => return Err(err.into()),
    };
    let mut parts = version.split('.');
    let major = parts.next().unwrap_or("0").parse::<u16>()?;
    let minor = parts.next().unwrap_or("0").parse::<u16>()?;
    if (major, minor) >= minimum {
        return Ok(version);
    }
    Ok(default)
}

// Some standalone Command Line Tools can compile Intel Swift but ship
// ARM-only back-deployment libraries. Check the bridge's actual references
// since the required libraries vary with Swift and the deployment target.
fn check_intel_libraries(
    bridge: &Path,
    libraries: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let symbols = Command::new("xcrun")
        .args(["nm", "-ju"])
        .arg(bridge)
        .output()?;
    if !symbols.status.success() {
        return Err("Failed to inspect the Intel Swift bridge with xcrun nm".into());
    }

    for symbol in std::str::from_utf8(&symbols.stdout)?.lines() {
        let Some(suffix) = symbol.strip_prefix("__swift_FORCE_LOAD_$_swiftCompatibility") else {
            continue;
        };
        let archive = libraries.join(format!("libswiftCompatibility{suffix}.a"));
        let status = Command::new("xcrun")
            .arg("lipo")
            .arg(&archive)
            .args(["-verify_arch", "x86_64"])
            .status()?;
        if !status.success() {
            return Err(format!(
                "Intel macOS builds require x86_64 Swift support in {}. \
                 Select full Xcode with DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer and retry.",
                archive.display()
            )
            .into());
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=src/touch_id.swift");
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rerun-if-env-changed=SDKROOT");
    if env::var("CARGO_CFG_TARGET_OS")? != "macos" {
        return Ok(());
    }

    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let (arch, minimum) = match env::var("CARGO_CFG_TARGET_ARCH")?.as_str() {
        "aarch64" => ("arm64", (11, 0)),
        "x86_64" => ("x86_64", (10, 15)),
        arch => return Err(format!("Unsupported Mac architecture: {arch}").into()),
    };
    // Rust's Intel default of 10.12 can leave the Swift runtime unresolved
    // at launch. Link the executable for the same OS as the Swift bridge.
    let version = deployment_target(minimum)?;
    println!("cargo:rustc-env=MACOSX_DEPLOYMENT_TARGET={version}");
    let target = format!("{arch}-apple-macosx{version}");
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("Missing OUT_DIR")?);
    let bridge = out.join("libtouch_id.a");
    let status = Command::new("xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-target",
            &target,
            "-O",
            "-parse-as-library",
            "-emit-library",
            "-static",
            "src/touch_id.swift",
            "-o",
        ])
        .arg(&bridge)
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
    let swiftc = Command::new("xcrun")
        .args(["--sdk", "macosx", "--find", "swiftc"])
        .output()?;
    if !swiftc.status.success() {
        return Err("Could not locate the Swift compiler".into());
    }
    let path = PathBuf::from(String::from_utf8(swiftc.stdout)?.trim());
    let toolchain = path.ancestors().nth(2).ok_or("Missing Swift toolchain")?;
    let libraries = toolchain.join("lib/swift/macosx");
    if arch == "x86_64" {
        check_intel_libraries(&bridge, &libraries)?;
    }
    println!("cargo:rustc-link-search=native={}", libraries.display());
    println!("cargo:rustc-link-lib=static=touch_id");
    Ok(())
}
