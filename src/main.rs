#[cfg(all(windows, target_env = "gnu", target_arch = "x86_64"))]
mod load_config;

use discordlane::config::{Command, USAGE};
use discordlane::forwarder::{ForwarderConfig, run_forwarder};
use discordlane::hosts::{disable_hosts, enable_hosts};
use discordlane::probe::{resolve_selection, run_probe};
use discordlane::status;
use discordlane::tls::SplitMode;
use discordlane::win32::harden_dll_search_path;
use discordlane::windows_service::{
    InstallOptions, cleanup_windivert, install, is_http_port_conflict, uninstall,
};
use discordlane::{eprint_line, print_line};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

macro_rules! safe_println {
    ($($arg:tt)*) => {
        print_line(format_args!($($arg)*))
    };
}

macro_rules! safe_eprintln {
    ($($arg:tt)*) => {
        eprint_line(format_args!($($arg)*))
    };
}

fn install_error_code(error: &std::io::Error) -> ExitCode {
    if is_http_port_conflict(error) {
        ExitCode::from(3)
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    // Restrict implicit DLL loading to System32 before touching WinHTTP/DNSAPI.
    harden_dll_search_path();

    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect();
    let Ok(args) = args else {
        safe_eprintln!("arguments must contain valid Unicode");
        return ExitCode::from(2);
    };

    let command = match Command::parse(args) {
        Ok(c) => c,
        Err(e) => {
            safe_eprintln!("{e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let ok = match command {
        Command::Help => {
            safe_println!("{USAGE}");
            true
        }
        Command::Version => {
            safe_println!("discordlane {}", env!("CARGO_PKG_VERSION"));
            true
        }
        Command::Status(policy) => status::print_status(policy),
        Command::DohTest(host, policy) => status::print_doh_test(&host, policy),
        Command::Probe(mode, policy) => run_probe(policy, mode),
        Command::Run(run_args) => {
            // SOCKS5 forwards the original ClientHello. A direct probe tests a different route.
            let split_mode = if run_args.upstream_socks5.is_some() {
                SplitMode::MidSni
            } else {
                match resolve_selection(run_args.split_mode) {
                    Ok(mode) => mode,
                    Err(e) => {
                        safe_eprintln!("discordlane run failed: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            };
            let stop = Arc::new(AtomicBool::new(false));
            let cfg = ForwarderConfig {
                http_redirect: run_args.http_redirect,
                bind_v4: run_args.bind_v4,
                bind_v6: run_args.bind_v6,
                policy: run_args.policy,
                split_mode,
                upstream_socks5: run_args.upstream_socks5,
                cache_file: run_args.cache_file,
                log_file: run_args.log_file,
                prewarm: run_args.prewarm,
            };
            match run_forwarder(cfg, stop) {
                Ok(()) => true,
                Err(e) => {
                    safe_eprintln!("Forwarder error: {e}");
                    false
                }
            }
        }
        Command::On {
            include_ipv6,
            policy,
        } => match enable_hosts(policy, include_ipv6) {
            Ok(()) => true,
            Err(e) => {
                safe_eprintln!("discordlane on failed: {e}");
                false
            }
        },
        Command::Off => match disable_hosts() {
            Ok(()) => true,
            Err(e) => {
                safe_eprintln!("discordlane off failed: {e}");
                false
            }
        },
        Command::Install {
            include_ipv6,
            http_redirect,
            split_mode,
            policy,
        } => match install(InstallOptions {
            policy,
            include_ipv6,
            http_redirect,
            split_mode,
        }) {
            Ok(()) => true,
            Err(e) => {
                safe_eprintln!("discordlane install failed: {e}");
                return install_error_code(&e);
            }
        },
        Command::Uninstall => match uninstall() {
            Ok(()) => true,
            Err(e) => {
                safe_eprintln!("discordlane uninstall failed: {e}");
                false
            }
        },
        Command::CleanupWinDivert => match cleanup_windivert() {
            Ok(()) => true,
            Err(e) => {
                safe_eprintln!("discordlane cleanup-windivert failed: {e}");
                false
            }
        },
    };

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use discordlane::windows_service::HttpPortConflict;
    use std::io::{Error, ErrorKind};

    #[test]
    fn install_code_three_requires_the_typed_conflict() {
        let conflict = Error::new(ErrorKind::AddrInUse, HttpPortConflict("port 80".into()));
        assert_eq!(install_error_code(&conflict), ExitCode::from(3));
        for error in [
            Error::new(ErrorKind::AddrInUse, "port 80"),
            Error::other("probe failed"),
        ] {
            assert_eq!(install_error_code(&error), ExitCode::FAILURE);
        }
    }
}
