use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rerun-if-env-changed=TOOLCHAINS");
    println!("cargo:rerun-if-changed=bluetooth/macos.swift");
    println!("cargo:rerun-if-changed=bluetooth/Info.plist");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
        || env::var_os("CARGO_FEATURE_BLUETOOTH").is_none()
    {
        return;
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let src = manifest.join("bluetooth");
    let sdk = Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .expect("macOS Bluetooth requires the Xcode command-line tools");
    assert!(sdk.status.success(), "could not locate the macOS SDK");
    let sdk = PathBuf::from(String::from_utf8(sdk.stdout).expect("SDK path").trim());
    let swiftc = Command::new("xcrun")
        .args(["--sdk", "macosx", "--find", "swiftc"])
        .output()
        .expect("could not locate swiftc");
    assert!(swiftc.status.success(), "could not locate swiftc");
    let swiftc = PathBuf::from(
        String::from_utf8(swiftc.stdout)
            .expect("swiftc path")
            .trim(),
    );
    let swift_lib = swiftc
        .ancestors()
        .nth(2)
        .expect("Swift toolchain directory")
        .join("lib/swift/macosx");

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("unsupported macOS Bluetooth target: {other:?}"),
    };
    let version = env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| {
        if arch == "arm64" {
            "11.0".into()
        } else {
            "10.15".into()
        }
    });
    let target = format!("{arch}-apple-macosx{version}");
    let success = Command::new("xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-O",
            "-emit-library",
            "-static",
            "-parse-as-library",
        ])
        .args(["-module-name", "TarnetBluetooth", "-target", &target])
        .arg("-sdk")
        .arg(&sdk)
        .arg("-module-cache-path")
        .arg(out.join("swift-cache"))
        .arg(src.join("macos.swift"))
        .arg("-o")
        .arg(out.join("libtarnet_bluetooth.a"))
        .status()
        .expect("could not start swiftc for macOS Bluetooth")
        .success();
    assert!(success, "could not compile macOS Bluetooth");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-search=native={}", swift_lib.display());
    println!(
        "cargo:rustc-link-search=native={}",
        sdk.join("usr/lib/swift").display()
    );
    println!("cargo:rustc-link-lib=static=tarnet_bluetooth");
    println!("cargo:rustc-link-lib=framework=CoreBluetooth");
    for arg in [
        "-sectcreate",
        "__TEXT",
        "__info_plist",
        src.join("Info.plist").to_str().expect("UTF-8 path"),
    ] {
        println!("cargo:rustc-link-arg=-Xlinker");
        println!("cargo:rustc-link-arg={arg}");
    }
}
