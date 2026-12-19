//! Select the Rust toolchain's COFF-aware linker for the GNU release binary.
//! GNU BFD ld leaves the PE Load Configuration directory empty.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=src/build.rs");
    let target = env::var("TARGET").expect("Cargo sets TARGET");
    if target == "x86_64-pc-windows-msvc" {
        println!("cargo::rustc-link-arg-bin=discordlane=/DEPENDENTLOADFLAG:0x800");
    }
    if target != "x86_64-pc-windows-gnu" {
        return;
    }

    let output = Command::new(env::var_os("RUSTC").expect("Cargo sets RUSTC"))
        .args(["--print", "target-libdir"])
        .output()
        .expect("query rustc's host library directory");
    assert!(
        output.status.success(),
        "rustc --print target-libdir failed"
    );
    let libdir = String::from_utf8(output.stdout).expect("Unicode Rust toolchain path");
    let linker_dir = Path::new(libdir.trim())
        .parent()
        .expect("Rust sysroot")
        .join("bin/gcc-ld");

    // The bundled MinGW driver invokes ld directly. Override that GCC spec so it
    // finds rust-lld through its ld.lld wrapper, including on paths with spaces.
    let specs = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"))
        .join("discordlane-lld.specs");
    fs::write(&specs, b"*linker:\nld.lld\n\n").expect("write GCC linker selection");
    println!(
        "cargo::rustc-link-arg-bin=discordlane=-B{}",
        linker_dir.display()
    );
    println!(
        "cargo::rustc-link-arg-bin=discordlane=-specs={}",
        specs.display()
    );
    println!("cargo::rustc-link-arg-bin=discordlane=-Wl,--dependent-load-flag=0x800");
}
