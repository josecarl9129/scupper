//! Embed the build tools used for ABI evidence; absence is recorded as null.
use std::{env, process::Command};

fn version(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default()
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_QUALIFICATION").is_none() {
        return;
    }
    for key in ["RUSTC", "SDKROOT", "DEVELOPER_DIR"] {
        println!("cargo::rerun-if-env-changed={key}");
    }
    let rustc = env::var("RUSTC").unwrap_or_default();
    for (name, value) in [
        ("RUSTC", version(&rustc, &["-Vv"])),
        ("CC", version("/usr/bin/cc", &["--version"])),
        ("SDK", version("/usr/bin/xcrun", &["--show-sdk-version"])),
    ] {
        println!("cargo::rustc-env=SCUPPER_ABI_BUILD_{name}_VERSION={value}");
    }
}
