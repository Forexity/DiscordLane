//! DiscordLane: zero-driver local SNI-inspecting TLS record-split
//! forwarder, hardened Windows DoH resolver, and safe Windows lifecycle tools.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod config;
pub mod doh;
pub mod forwarder;
pub mod hosts;
pub mod http_redirect;
pub mod probe;
pub mod status;
pub mod tls;
pub mod win32;
pub mod windows_service;

/// R5-3: Non-panicking stdout line writer so broken pipes never unwind past rollback or cleanup.
pub fn print_line(args: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{args}");
}

/// R5-3: Non-panicking stderr line writer so broken pipes never unwind past rollback or cleanup.
pub fn eprint_line(args: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{args}");
}

macro_rules! safe_println {
    ($($arg:tt)*) => {
        $crate::print_line(format_args!($($arg)*))
    };
}

macro_rules! safe_eprintln {
    ($($arg:tt)*) => {
        $crate::eprint_line(format_args!($($arg)*))
    };
}

pub(crate) use {safe_eprintln, safe_println};

#[cfg(test)]
pub(crate) fn test_dir(name: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "discordlane-test-{}-{}-{name}",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}
