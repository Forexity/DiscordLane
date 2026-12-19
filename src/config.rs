use crate::tls::SplitMode;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;

pub const DEFAULT_HOSTS: &[&str] = &[
    "discord.com",
    "www.discord.com",
    "status.discord.com",
    "support.discord.com",
    "click.discord.com",
    "updates.discord.com",
    "discord.gg",
    "gateway.discord.gg",
    "gateway-us-east1-b.discord.gg",
    "gateway-us-east1-c.discord.gg",
    "gateway-us-east1-d.discord.gg",
    "remote-auth-gateway.discord.gg",
    "discordapp.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "discord.co",
];
pub const BETA_HOSTS: &[&str] = &["ptb.discord.com", "canary.discord.com"];
const FAMILIES: &[&str] = &[
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.co",
];

/// ASCII DNS host syntax. No trimming, trailing dot, URL interpretation, or numeric shorthand.
pub fn normalize_hostname(input: &str) -> Result<String, &'static str> {
    if input.is_empty() || input.len() > 253 || !input.is_ascii() {
        return Err("expected an ASCII hostname of 1 to 253 bytes");
    }
    for label in input.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid hostname label");
        }
    }
    let host = input.to_ascii_lowercase();
    let numeric = host.split('.').all(|s| {
        s.bytes().all(|b| b.is_ascii_digit())
            || s.strip_prefix("0x")
                .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    if numeric || input.parse::<IpAddr>().is_ok() {
        return Err("IP literals are not hostnames");
    }
    Ok(host)
}

/// Normalize a TLS SNI or HTTP Host header value: allows a single optional trailing FQDN dot
/// (e.g. `DISCORD.COM.`), then applies strict `normalize_hostname`.
pub fn normalize_sni_hostname(input: &str) -> Result<String, &'static str> {
    let trimmed = input.strip_suffix('.').unwrap_or(input);
    normalize_hostname(trimmed)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainPolicy {
    pub include_beta: bool,
}

fn at_or_below(host: &str, zone: &str) -> bool {
    host == zone
        || host
            .strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

impl DomainPolicy {
    pub fn hosts(self) -> impl Iterator<Item = &'static str> {
        DEFAULT_HOSTS
            .iter()
            .chain(BETA_HOSTS.iter().filter(move |_| self.include_beta))
            .copied()
    }

    pub fn allows(self, input: &str) -> bool {
        let Ok(host) = normalize_sni_hostname(input) else {
            return false;
        };
        if BETA_HOSTS.iter().any(|zone| at_or_below(&host, zone)) {
            return self.include_beta;
        }
        DEFAULT_HOSTS.contains(&host.as_str())
            || FAMILIES.iter().any(|zone| {
                host.strip_suffix(zone)
                    .is_some_and(|prefix| prefix.ends_with('.'))
            })
    }
}

/// Selection at the CLI boundary. The forwarder and scheduled task only take concrete modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitModeSelection {
    Auto,
    Fixed(SplitMode),
}

impl SplitModeSelection {
    fn parse(value: &str) -> Result<Self, String> {
        if value.eq_ignore_ascii_case("auto") {
            Ok(Self::Auto)
        } else {
            SplitMode::parse(value).map(Self::Fixed).map_err(|_| format!(
                "invalid split mode '{value}'; expected auto, mid-sni, two-writes, first-byte, or multi-record"
            ))
        }
    }
}

pub const USAGE: &str = "\
DiscordLane (discordlane) — Zero-driver local TLS record-split forwarder for Discord
Usage:
  discordlane --version | -V
  discordlane run [--bind 127.77.0.1:443] [--bind-v6 [::1]:443] [--http-redirect]
          [--split-mode auto|mid-sni|two-writes|first-byte|multi-record]
          [--upstream-socks5 127.0.0.1:10808] [--cache-file PATH] [--log-file PATH]
          [--no-prewarm] [--include-beta]
          Default: mid-sni. Auto probes once at startup. SOCKS5 forwards plain TLS via the proxy.
  discordlane probe [--split-mode auto|mid-sni|two-writes|first-byte|multi-record] [--include-beta]
          Default: plain TLS and all four modes. A concrete mode compares plain TLS with that mode.
  discordlane status [--include-beta]
  discordlane doh-test <domain> [--include-beta]
  discordlane on [--ipv6] [--include-beta]                (Administrator)
  discordlane off                                         (Administrator)
  discordlane install [--ipv6|--no-ipv6] [--http-redirect] [--split-mode ...] [--include-beta] (Administrator)
          Default: auto on the three core hosts. The task starts with the selected concrete mode.
  discordlane uninstall                                   (Administrator)
  discordlane cleanup-windivert                           (Administrator)";

#[derive(Debug, PartialEq, Eq)]
pub struct RunArgs {
    pub bind_v4: SocketAddr,
    pub bind_v6: Option<SocketAddr>,
    pub http_redirect: bool,
    pub split_mode: SplitModeSelection,
    pub upstream_socks5: Option<SocketAddr>,
    pub cache_file: Option<PathBuf>,
    pub log_file: Option<PathBuf>,
    pub prewarm: bool,
    pub policy: DomainPolicy,
}

impl Default for RunArgs {
    fn default() -> Self {
        Self {
            bind_v4: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 77, 0, 1), 443)),
            bind_v6: None,
            http_redirect: false,
            split_mode: SplitModeSelection::Fixed(SplitMode::MidSni),
            upstream_socks5: None,
            cache_file: None,
            log_file: None,
            prewarm: true,
            policy: DomainPolicy::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Run(RunArgs),
    Probe(SplitModeSelection, DomainPolicy),
    Status(DomainPolicy),
    DohTest(String, DomainPolicy),
    On {
        include_ipv6: bool,
        policy: DomainPolicy,
    },
    Off,
    Install {
        include_ipv6: bool,
        http_redirect: bool,
        split_mode: SplitModeSelection,
        policy: DomainPolicy,
    },
    Uninstall,
    CleanupWinDivert,
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

impl Command {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut args = args.into_iter();
        let Some(action) = args.next() else {
            return Ok(Self::Help);
        };
        if matches!(action.as_str(), "-h" | "--help" | "help") && args.next().is_none() {
            return Ok(Self::Help);
        }

        match action.as_str() {
            "-V" | "--version" if args.next().is_none() => Ok(Self::Version),
            "status" => {
                let mut policy = DomainPolicy::default();
                for arg in args {
                    match arg.as_str() {
                        "--include-beta" if !policy.include_beta => policy.include_beta = true,
                        _ => return Err(format!("unexpected argument: {arg}")),
                    }
                }
                Ok(Self::Status(policy))
            }
            "doh-test" => {
                let mut policy = DomainPolicy::default();
                let mut domain = None;
                for arg in args {
                    match arg.as_str() {
                        "--include-beta" if !policy.include_beta => policy.include_beta = true,
                        _ if !arg.starts_with('-') && domain.is_none() => {
                            domain = Some(normalize_hostname(&arg)?);
                        }
                        _ => return Err(format!("unexpected argument: {arg}")),
                    }
                }
                Ok(Self::DohTest(
                    domain.ok_or("doh-test requires a hostname")?,
                    policy,
                ))
            }
            "probe" => {
                let mut policy = DomainPolicy::default();
                let mut mode = SplitModeSelection::Auto;
                while let Some(arg) = args.next() {
                    match arg.as_str() {
                        "--include-beta" if !policy.include_beta => policy.include_beta = true,
                        "--split-mode" => {
                            mode = SplitModeSelection::parse(&next_val(&mut args, "--split-mode")?)?
                        }
                        _ => return Err(format!("unexpected argument: {arg}")),
                    }
                }
                Ok(Self::Probe(mode, policy))
            }
            "run" => {
                let mut cfg = RunArgs::default();
                while let Some(arg) = args.next() {
                    match arg.as_str() {
                        "--bind" => {
                            let v = next_val(&mut args, "--bind")?;
                            cfg.bind_v4 = v
                                .parse()
                                .map_err(|e| format!("invalid --bind address '{v}': {e}"))?;
                        }
                        "--bind-v6" => {
                            let v = next_val(&mut args, "--bind-v6")?;
                            cfg.bind_v6 =
                                Some(v.parse().map_err(|e| {
                                    format!("invalid --bind-v6 address '{v}': {e}")
                                })?);
                        }
                        "--http-redirect" => cfg.http_redirect = true,
                        "--split-mode" => {
                            cfg.split_mode =
                                SplitModeSelection::parse(&next_val(&mut args, "--split-mode")?)?;
                        }
                        "--upstream-socks5" => {
                            let v = next_val(&mut args, "--upstream-socks5")?;
                            cfg.upstream_socks5 = Some(v.parse().map_err(|e| {
                                format!("invalid --upstream-socks5 address '{v}': {e}")
                            })?);
                        }
                        "--cache-file" => {
                            cfg.cache_file =
                                Some(PathBuf::from(next_val(&mut args, "--cache-file")?));
                        }
                        "--log-file" => {
                            cfg.log_file = Some(PathBuf::from(next_val(&mut args, "--log-file")?));
                        }
                        "--no-prewarm" => cfg.prewarm = false,
                        "--include-beta" if !cfg.policy.include_beta => {
                            cfg.policy.include_beta = true;
                        }
                        _ => return Err(format!("unexpected argument: {arg}")),
                    }
                }
                if !cfg.bind_v4.is_ipv4() || !cfg.bind_v4.ip().is_loopback() {
                    return Err("--bind must be an IPv4 loopback address".into());
                }
                if let Some(v6) = cfg.bind_v6
                    && (!v6.is_ipv6() || !v6.ip().is_loopback())
                {
                    return Err("--bind-v6 must be an IPv6 loopback address".into());
                }
                if let Some(socks) = cfg.upstream_socks5
                    && !socks.ip().is_loopback()
                {
                    return Err("--upstream-socks5 must be a loopback address".into());
                }
                if cfg.http_redirect
                    && (cfg.bind_v4.port() == 80 || cfg.bind_v6.is_some_and(|v6| v6.port() == 80))
                {
                    return Err(
                        "TLS bind address cannot use port 80 when --http-redirect is enabled"
                            .into(),
                    );
                }
                Ok(Self::Run(cfg))
            }
            "on" => {
                let mut include_ipv6 = false;
                let mut policy = DomainPolicy::default();
                for arg in args {
                    match arg.as_str() {
                        "--ipv6" if !include_ipv6 => include_ipv6 = true,
                        "--include-beta" if !policy.include_beta => policy.include_beta = true,
                        _ => return Err(format!("unexpected argument: {arg}")),
                    }
                }
                Ok(Self::On {
                    include_ipv6,
                    policy,
                })
            }
            "off" => {
                if let Some(arg) = args.next() {
                    return Err(format!("unexpected argument: {arg}"));
                }
                Ok(Self::Off)
            }
            "install" => {
                // H7: Default to IPv6 enabled on install so IPv6-capable TTNET lines
                // cannot fall through to ISP fake AAAA blockpage; use --no-ipv6 to opt out.
                let mut include_ipv6 = true;
                let mut ipv6_flag_seen = false;
                let mut http_redirect = false;
                let mut split_mode = SplitModeSelection::Auto;
                let mut policy = DomainPolicy::default();
                while let Some(arg) = args.next() {
                    match arg.as_str() {
                        "--ipv6" if !ipv6_flag_seen => {
                            include_ipv6 = true;
                            ipv6_flag_seen = true;
                        }
                        "--no-ipv6" if !ipv6_flag_seen => {
                            include_ipv6 = false;
                            ipv6_flag_seen = true;
                        }
                        "--http-redirect" if !http_redirect => http_redirect = true,
                        "--split-mode" => {
                            split_mode =
                                SplitModeSelection::parse(&next_val(&mut args, "--split-mode")?)?;
                        }
                        "--include-beta" if !policy.include_beta => policy.include_beta = true,
                        _ => return Err(format!("unexpected argument: {arg}")),
                    }
                }
                Ok(Self::Install {
                    include_ipv6,
                    http_redirect,
                    split_mode,
                    policy,
                })
            }
            "uninstall" => {
                if let Some(arg) = args.next() {
                    return Err(format!("unexpected argument: {arg}"));
                }
                Ok(Self::Uninstall)
            }
            "cleanup-windivert" => {
                if let Some(arg) = args.next() {
                    return Err(format!("unexpected argument: {arg}"));
                }
                Ok(Self::CleanupWinDivert)
            }
            _ => Err(format!("unknown command: {action}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_and_beta_lists_are_distinct() {
        let p = DomainPolicy::default();
        assert_eq!(p.hosts().count(), 16);
        assert!(p.hosts().all(|h| p.allows(h)));
        assert_eq!(DomainPolicy { include_beta: true }.hosts().count(), 18);
        assert!(!p.allows("nested.ptb.discord.com"));
        assert!(DomainPolicy { include_beta: true }.allows("CANARY.DISCORD.COM"));
        assert!(p.allows("DISCORD.COM."));
    }
    #[test]
    fn suffixes_require_a_label_boundary() {
        let p = DomainPolicy::default();
        assert!(p.allows("US.WEST.Discord.Gg"));
        for h in [
            "evildiscord.com",
            "evil-discord.com",
            "discord.com.example",
            "discord.com.evil.net",
            "discord.media",
            "x.discord.media",
        ] {
            assert!(!p.allows(h), "{h}");
        }
    }
    #[test]
    fn rejects_non_host_inputs() {
        for h in [
            "",
            " discord.com",
            "discord.com.",
            ".discord.com",
            "a..b",
            "a\tb",
            "a\0b",
            "é.com",
            "127.0.0.1",
            "127.1",
            "0x7f000001",
            "0x7f.1",
            "[::1]",
            "::1",
            "a:443",
            "-a.com",
            "a-.com",
        ] {
            assert!(normalize_hostname(h).is_err(), "{h}");
        }
        assert_eq!(
            normalize_sni_hostname("DISCORD.COM.").unwrap(),
            "discord.com"
        );
        assert!(normalize_sni_hostname("discord.com..").is_err());
    }
    #[test]
    fn dns_length_boundaries() {
        let l = "a".repeat(63);
        let max = format!("{l}.{l}.{l}.{}", "z".repeat(61));
        assert!(normalize_hostname(&max).is_ok());
        assert!(normalize_hostname(&(max + "x")).is_err());
        assert!(normalize_hostname(&"a".repeat(64)).is_err());
    }
    #[test]
    fn cli_mode_defaults_overrides_and_version() {
        let parse = |args: &[&str]| Command::parse(args.iter().map(|s| s.to_string()));
        let mode = |args: &[&str]| match parse(args).unwrap() {
            Command::Run(cfg) => cfg.split_mode,
            Command::Install { split_mode, .. } | Command::Probe(split_mode, _) => split_mode,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(mode(&["run"]), SplitModeSelection::Fixed(SplitMode::MidSni));
        assert_eq!(mode(&["install"]), SplitModeSelection::Auto);
        assert_eq!(mode(&["probe"]), SplitModeSelection::Auto);
        for action in ["install", "run", "probe"] {
            assert_eq!(
                mode(&[action, "--split-mode", "auto"]),
                SplitModeSelection::Auto
            );
            for concrete in SplitMode::ALL {
                assert_eq!(
                    mode(&[action, "--split-mode", concrete.as_str()]),
                    SplitModeSelection::Fixed(concrete)
                );
            }
            assert!(parse(&[action, "--split-mode", "unknown"]).is_err());
            assert!(parse(&[action, "--split-mode"]).is_err());
        }
        for flag in ["--version", "-V"] {
            assert_eq!(parse(&[flag]).unwrap(), Command::Version);
            assert!(parse(&[flag, "extra"]).is_err());
        }
    }

    #[test]
    fn cli_validates_options_and_arity() {
        let parse = |args: &[&str]| Command::parse(args.iter().map(|s| s.to_string()));
        assert_eq!(
            parse(&["doh-test", "--include-beta", "EXAMPLE.ORG"]).unwrap(),
            Command::DohTest("example.org".into(), DomainPolicy { include_beta: true })
        );
        assert!(matches!(
            parse(&["run", "--bind", "127.77.0.1:443", "--split-mode", "mid-sni"]).unwrap(),
            Command::Run(_)
        ));
        assert!(matches!(
            parse(&["install", "--http-redirect"]).unwrap(),
            Command::Install { .. }
        ));
        for args in [
            &["doh-test"][..],
            &["status", "unexpected"],
            &["status", "--include-beta", "--include-beta"],
            &["doh-test", "example.org", "other.org"],
            &["unknown-cmd"],
            // R3-6: Reject mismatched bind families, non-loopback binds, and TLS/HTTP port-80 self-conflicts.
            &["run", "--bind", "[::1]:443"],
            &["run", "--bind", "0.0.0.0:443"],
            &["run", "--bind-v6", "127.77.0.1:443"],
            &["run", "--bind-v6", "[::]:443"],
            &["run", "--upstream-socks5", "192.0.2.1:1080"],
            &["run", "--bind", "127.77.0.1:80", "--http-redirect"],
            &["run", "--bind-v6", "[::1]:80", "--http-redirect"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
        // L7-3: Command::parse remains pure and cwd-independent so `status`/`on` inspecting a
        // foreground forwarder's CLI arguments from a different working directory never raises a
        // false conflict; runtime collision enforcement happens in `forwarder::run_forwarder`.
        let cwd_state = std::env::current_dir().unwrap().join("state");
        let cwd_state_str = cwd_state.to_string_lossy().into_owned();
        assert!(matches!(
            parse(&["run", "--cache-file", "state", "--log-file", &cwd_state_str]).unwrap(),
            Command::Run(_)
        ));
    }
}
