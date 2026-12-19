//! Preflight considers all overlapping binds. Active checks prefer a verified exact endpoint.
#[cfg(windows)]
use super::INSTALL_DIR;
#[cfg(windows)]
use crate::config::{Command, DomainPolicy, RunArgs};
use crate::status::read_windows_timeout_stop;
use crate::win32::system32_dir;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const QUERY_TIMEOUT: Duration = Duration::from_secs(12);

const LISTENERS: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
try {
    $addresses = @('0.0.0.0','::',ADDRESS_LIST)
    $rows = CimCmdlets\Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter 'State=2 AND (PORT_FILTER)PID_FILTER'
    foreach ($row in $rows) {
        if ($row.LocalAddress -notin $addresses) { continue }
        $name='unknown'
        $image=''
        $sid=''
        $cmdline=''
        $proc=CimCmdlets\Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId='+$row.OwningProcess)
        if ($null -ne $proc) {
            $name=$proc.Name
            $image=$proc.ExecutablePath
            $cmdline = if ($proc.CommandLine) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($proc.CommandLine)) } else { '' }
            if ($name -ieq 'discordlane.exe') {
                try {
                    $sid=(CimCmdlets\Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid).Sid
                    if ($sid -ne 'S-1-5-19' -and $sid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { $sid='self' }
                } catch {}
            }
        }
        [Console]::WriteLine(("{0}`t{1}`t{2}`t{3}`t{4}`t{5}`t{6}" -f $row.LocalAddress,$row.LocalPort,$row.OwningProcess,$name,$image,$sid,$cmdline))
    }
    'END'
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"#;

#[derive(Debug)]
struct Listener {
    address: SocketAddr,
    pid: u32,
    name: String,
    #[cfg(windows)]
    image: String,
    #[cfg(windows)]
    sid: String,
    #[cfg(windows)]
    // None means the command line was inaccessible. A visible executable with
    // no arguments is contradictory evidence, not an unavailable command line.
    args: Option<String>,
}

impl Listener {
    #[cfg(windows)]
    fn status_image_matches(&self, manual: Option<&str>) -> bool {
        !self.image.is_empty()
            && manual.is_some_and(|path| {
                self.image.eq_ignore_ascii_case(path)
                    || (self.sid == "self"
                        && self.name.eq_ignore_ascii_case("discordlane.exe")
                        && same_binary_bytes(path, &self.image).unwrap_or(false))
            })
    }

    #[cfg(windows)]
    fn restricted_for(&self, addr: SocketAddr, manual: Option<&str>, elevated: bool) -> bool {
        if elevated
            || self.address != addr
            || addr.ip().is_unspecified()
            || !self.name.eq_ignore_ascii_case("discordlane.exe")
            || (!self.image.is_empty() && !self.sid.is_empty() && self.args.is_some())
            || !matches!(self.sid.as_str(), "" | "self" | "S-1-5-19")
        {
            return false;
        }
        let service = self.sid == "S-1-5-19";
        if !self.image.is_empty()
            && !self
                .image
                .eq_ignore_ascii_case(&format!(r"{INSTALL_DIR}\discordlane.exe"))
            && (service || !self.status_image_matches(manual))
        {
            return false;
        }
        self.args.as_deref().is_none_or(|args| {
            (!service || super::task::valid_args(args))
                && matches!(
                    Command::parse(windows_args(args)),
                    Ok(Command::Run(cfg)) if cfg.bind_v4 == addr || cfg.bind_v6 == Some(addr)
                )
        })
    }

    fn overlaps(&self, addr: SocketAddr) -> bool {
        let bound = self.address.ip();
        self.address.port() == addr.port()
            && (bound == addr.ip()
                || (bound.is_unspecified() && (bound.is_ipv6() == addr.is_ipv6())))
    }

    fn conflict(&self) -> io::Error {
        let mut message = format!(
            "{} kullanımda / Port in use by {} (PID {}).",
            self.address, self.name, self.pid
        );
        if self.address.port() == 80 {
            message.push_str(
                " --http-redirect olmadan tekrar deneyin. / Retry without --http-redirect.",
            );
        } else {
            message.push_str(
                " Bağlantı noktasını boşaltıp tekrar deneyin. / Free the port and retry.",
            );
        }
        io::Error::new(ErrorKind::AddrInUse, message)
    }

    #[cfg(windows)]
    fn preflight_conflict(&self) -> io::Error {
        let error = self.conflict();
        if self.address.port() == 80 {
            io::Error::new(
                ErrorKind::AddrInUse,
                super::HttpPortConflict(error.to_string()),
            )
        } else {
            error
        }
    }
}

/// Compare the two pinned executables in bounded chunks, only for foreground status.
#[cfg(windows)]
fn same_binary_bytes(manual: &str, image: &str) -> io::Result<bool> {
    use crate::win32::files::pin;
    use std::io::Read;

    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    let mut a = pin(manual.as_ref(), false, false)?;
    let mut b = pin(image.as_ref(), false, false)?;
    let len = a.metadata()?.len();
    if !(1..=MAX_BYTES).contains(&len) || len != b.metadata()?.len() {
        return Ok(false);
    }
    let mut left = [0; 8192];
    let mut right = [0; 8192];
    let mut remaining = len as usize;
    while remaining > 0 {
        let n = remaining.min(left.len());
        a.read_exact(&mut left[..n])?;
        b.read_exact(&mut right[..n])?;
        if left[..n] != right[..n] {
            return Ok(false);
        }
        remaining -= n;
    }
    Ok(true)
}

// PowerShell emits canonical, padded Base64. Reject malformed or truncated
// reports rather than treating a decoding error as restricted process metadata.
fn decode_command_line(encoded: &str) -> Option<String> {
    fn digit(byte: u8) -> Option<u8> {
        Some(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let (groups, remainder) = encoded.as_bytes().as_chunks::<4>();
    if !remainder.is_empty() {
        return None;
    }
    let mut decoded = Vec::with_capacity(groups.len() * 3);
    for (index, &[a, b, c, d]) in groups.iter().enumerate() {
        let (a, b) = (digit(a)?, digit(b)?);
        decoded.push(a << 2 | b >> 4);
        if c == b'=' {
            if index + 1 != groups.len() || d != b'=' || b & 15 != 0 {
                return None;
            }
            break;
        }
        let c = digit(c)?;
        decoded.push(b << 4 | c >> 2);
        if d == b'=' {
            if index + 1 != groups.len() || c & 3 != 0 {
                return None;
            }
            break;
        }
        decoded.push(c << 6 | digit(d)?);
    }
    String::from_utf8(decoded)
        .ok()
        .filter(|s| !s.contains('\0'))
}

/// Windows parses argv[0] specially: every quote toggles quoting, even after a
/// backslash. Keep the remaining arguments verbatim for exact task comparisons.
#[cfg(windows)]
fn after_executable(command: &str) -> &str {
    let mut quoted = false;
    for (i, ch) in command.char_indices() {
        match ch {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => return command[i..].trim_start_matches([' ', '\t']),
            _ => {}
        }
    }
    ""
}

fn parse_listeners(output: &str) -> io::Result<Vec<Listener>> {
    let malformed = || {
        io::Error::new(
            ErrorKind::InvalidData,
            "invalid Windows TCP listener report",
        )
    };
    let mut lines = output.lines();
    if lines.next_back() != Some("END") {
        return Err(malformed());
    }
    lines
        .map(|line| {
            let mut fields = line.split('\t');
            let ip = fields
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(malformed)?;
            let port = fields
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(malformed)?;
            let pid = fields
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(malformed)?;
            let name = fields
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(malformed)?;
            let _image = fields.next().ok_or_else(malformed)?;
            let _sid = fields.next().ok_or_else(malformed)?;
            let _command =
                decode_command_line(fields.next().ok_or_else(malformed)?).ok_or_else(malformed)?;
            if fields.next().is_some() {
                return Err(malformed());
            }
            Ok(Listener {
                address: SocketAddr::new(ip, port),
                pid,
                name: name.into(),
                #[cfg(windows)]
                image: _image.into(),
                #[cfg(windows)]
                sid: _sid.into(),
                #[cfg(windows)]
                args: (!_command.is_empty()).then(|| after_executable(&_command).to_owned()),
            })
        })
        .collect()
}

#[cfg(windows)]
fn snapshot(addrs: &[SocketAddr]) -> io::Result<Vec<Listener>> {
    snapshot_timeout_stop(addrs, QUERY_TIMEOUT, None)
}

fn snapshot_timeout_stop(
    addrs: &[SocketAddr],
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> io::Result<Vec<Listener>> {
    let mut ports: Vec<_> = addrs.iter().map(SocketAddr::port).collect();
    ports.sort_unstable();
    ports.dedup();
    // Interpolate only typed IP addresses and u16 ports into the constant script.
    let port_list = ports
        .iter()
        .map(|p| format!("LocalPort={p}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let addr_list = addrs
        .iter()
        .map(|addr| format!("'{}'", addr.ip()))
        .collect::<Vec<_>>()
        .join(",");
    let script = LISTENERS
        .replace("PORT_FILTER", &port_list)
        .replace(
            "PID_FILTER",
            &if cfg!(test) {
                format!(" AND OwningProcess={}", std::process::id())
            } else {
                String::new()
            },
        )
        .replace("ADDRESS_LIST", &addr_list);
    let text = read_windows_timeout_stop(&system32_dir()?, &script, timeout, stop)?;
    parse_listeners(&text)
}

#[cfg(windows)]
fn verified(rows: &[Listener], required: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
    owned(rows, required, None).map_err(Listener::preflight_conflict)
}

/// Preflight accepts only the installed, service-owned executable and a known task command line. An
/// existing installation may still own its listeners during upgrade preflight.
#[cfg(windows)]
pub(super) fn installed_listeners(required: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
    verified(&snapshot(required)?, required)
}

#[cfg(windows)]
// after_executable has stripped argv[0]. Apply Windows argument quoting:
// only backslashes before a quote are special, and doubled quotes inside quotes are literal.
fn windows_args(args: &str) -> Vec<String> {
    let mut chars = args.chars().peekable();
    let mut tokens = Vec::new();
    while chars.peek().is_some() {
        if chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {
            continue;
        }
        let mut token = String::new();
        let mut quoted = false;
        while let Some(c) = chars.next() {
            match c {
                ' ' | '\t' if !quoted => break,
                '\\' => {
                    let mut n = 1;
                    while chars.next_if_eq(&'\\').is_some() {
                        n += 1;
                    }
                    if chars.peek() == Some(&'"') {
                        if n % 2 == 1 {
                            chars.next();
                            token.push_str(&"\\".repeat(n / 2));
                            token.push('"');
                            continue;
                        }
                        n /= 2;
                    }
                    token.push_str(&"\\".repeat(n));
                }
                '"' if quoted && chars.next_if_eq(&'"').is_some() => token.push('"'),
                '"' => quoted = !quoted,
                _ => token.push(c),
            }
        }
        tokens.push(token);
    }
    tokens
}

#[cfg(windows)]
fn owner(row: &Listener, manual: Option<&str>, expected: Option<&str>) -> Option<RunArgs> {
    let args = row.args.as_deref()?;
    let installed = format!(r"{INSTALL_DIR}\discordlane.exe");
    let service = row.image.eq_ignore_ascii_case(&installed)
        && row.sid == "S-1-5-19"
        && super::task::valid_args(args)
        && expected.is_none_or(|s| s == args);
    let foreground = expected.is_none()
        && manual.is_some_and(|p| p.eq_ignore_ascii_case(&row.image))
        && row.sid == "self";
    if (service || foreground)
        && let Ok(Command::Run(cfg)) = Command::parse(windows_args(args))
    {
        return Some(cfg);
    }
    None
}
#[cfg(windows)]
fn owned<'a>(
    rows: &'a [Listener],
    required: &[SocketAddr],
    expected: Option<&str>,
) -> Result<Vec<SocketAddr>, &'a Listener> {
    let mut pid = None;
    let mut ready = vec![];
    // A TLS conflict must take precedence even if HTTP appears first in the report/request.
    let ordered = required
        .iter()
        .filter(|a| a.port() != 80)
        .chain(required.iter().filter(|a| a.port() == 80));
    for &addr in ordered {
        for row in rows.iter().filter(|r| r.overlaps(addr)) {
            if owner(row, None, expected).is_none()
                || pid.replace(row.pid).is_some_and(|p| p != row.pid)
            {
                return Err(row);
            }
            if row.address == addr {
                ready.push(addr);
            }
        }
    }
    Ok(ready)
}
#[cfg(windows)]
pub(super) fn ready(required: &[SocketAddr], args: &str) -> io::Result<Vec<SocketAddr>> {
    owned(&snapshot(required)?, required, Some(args)).map_err(Listener::preflight_conflict)
}

#[cfg(windows)]
pub(super) fn starting_listeners(
    required: &[SocketAddr],
    args: &str,
) -> io::Result<Vec<SocketAddr>> {
    owned(&snapshot(required)?, required, Some(args)).map_err(Listener::conflict)
}

#[cfg(windows)]
enum Active<'a> {
    Missing,
    Restricted,
    Inspect(&'a Listener),
}

#[cfg(windows)]
fn active<'a>(
    rows: &'a [Listener],
    addr: SocketAddr,
    manual: Option<&str>,
    elevated: bool,
) -> io::Result<Active<'a>> {
    let mut exact = rows.iter().filter(|row| row.address == addr);
    let listener = exact.next();
    if let Some(extra) = exact.next() {
        return Err(extra.conflict());
    }
    // Callers must still verify this exact owner. Hidden metadata cannot override a conflict.
    if let Some(row) = listener
        && !row.restricted_for(addr, manual, elevated)
    {
        return Ok(Active::Inspect(row));
    }
    if let Some(row) = rows.iter().find(|r| r.address != addr && r.overlaps(addr)) {
        return Err(row.conflict());
    }
    Ok(if listener.is_some() {
        Active::Restricted
    } else {
        Active::Missing
    })
}

#[cfg(windows)]
fn check_active(
    rows: &[Listener],
    required: &[SocketAddr],
    manual: Option<&str>,
    expected: Option<&str>,
    beta: bool,
) -> io::Result<()> {
    let mut pid = None;
    let mut check = |addr| -> io::Result<RunArgs> {
        // Activation always requires full metadata and exact paths.
        let Active::Inspect(row) = active(rows, addr, manual, true)? else {
            return Err(io::Error::other(format!(
                "required discordlane listener missing at {addr}"
            )));
        };
        let cfg = owner(row, manual, expected).ok_or_else(|| row.conflict())?;
        if beta && !cfg.policy.include_beta {
            return Err(io::Error::other(
                "discordlane beta disabled; reinstall or run with --include-beta",
            ));
        }
        if pid.replace(row.pid).is_some_and(|p| p != row.pid) {
            return Err(row.conflict());
        }
        Ok(cfg)
    };
    let mut redirect = false;
    for &addr in required {
        redirect |= check(addr)?.http_redirect;
    }
    if redirect {
        for mut addr in required.iter().copied() {
            addr.set_port(80);
            if !check(addr)?.http_redirect {
                return Err(io::Error::other(format!(
                    "inconsistent HTTP redirector configuration at {addr}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn verify_for_on(v6: bool, policy: crate::config::DomainPolicy) -> io::Result<()> {
    let mut required = vec![SocketAddr::from(([127, 77, 0, 1], 443))];
    if v6 {
        required.push(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443)));
    }
    // Take one consistent snapshot covering every activated TLS endpoint and its
    // corresponding HTTP :80 endpoint. When `--http-redirect` is enabled on the verified
    // TLS process, every activated address family's :80 listener is verified on the exact same PID.
    let mut inspect = required.clone();
    inspect.extend(required.iter().map(|addr| SocketAddr::new(addr.ip(), 80)));
    let rows = snapshot(&inspect)?;
    let exe = std::env::current_exe()?;
    let args = if rows
        .iter()
        .any(|r| r.sid == "S-1-5-19" && required.contains(&r.address))
    {
        let t = super::task::query()?
            .filter(|t| t.running)
            .ok_or_else(|| io::Error::other("installed task not running"))?;
        Some(t.args)
    } else {
        None
    };
    check_active(
        &rows,
        &required,
        exe.to_str(),
        args.as_deref(),
        policy.include_beta,
    )
}
#[cfg(windows)]
pub(crate) fn status_listener(
    addr: SocketAddr,
    policy: crate::config::DomainPolicy,
) -> io::Result<String> {
    let rows = snapshot(&[addr])?;
    let exe = std::env::current_exe()?;
    describe(
        &rows,
        addr,
        exe.to_str(),
        policy,
        crate::win32::is_elevated(),
    )
}

#[cfg(windows)]
fn describe(
    rows: &[Listener],
    addr: SocketAddr,
    manual: Option<&str>,
    policy: DomainPolicy,
    elevated: bool,
) -> io::Result<String> {
    let row = match active(rows, addr, manual, elevated)? {
        Active::Missing => return Ok("not listening".into()),
        Active::Restricted => {
            return Ok(
                "listening (discordlane.exe detected; full ownership check requires Administrator)"
                    .into(),
            );
        }
        Active::Inspect(row) => row,
    };
    // A staged status launcher may be a private copy of the foreground user's
    // binary. Never pass this relaxed path to activation or install checks.
    let foreground = (row.sid == "self" && row.args.is_some() && row.status_image_matches(manual))
        .then_some(row.image.as_str());
    let running = owner(row, foreground, None).ok_or_else(|| row.conflict())?;
    if policy.include_beta && !running.policy.include_beta {
        return Ok(
            "listening (verified discordlane, beta disabled — reinstall or run with --include-beta)".into(),
        );
    }
    Ok("listening (verified discordlane)".into())
}
#[cfg(not(windows))]
pub(crate) fn status_listener(_: SocketAddr, _: crate::config::DomainPolicy) -> io::Result<String> {
    Err(ErrorKind::Unsupported.into())
}

pub(crate) fn address_in_use(error: &io::Error) -> bool {
    error.kind() == ErrorKind::AddrInUse || error.raw_os_error() == Some(10048)
}

#[cfg(test)]
pub(crate) fn bind_diagnostic_until(
    addr: SocketAddr,
    error: &io::Error,
    deadline: Instant,
    warn: impl FnOnce(&str),
) -> Option<io::Error> {
    bind_diagnostic_until_stop(addr, error, deadline, None, warn)
}

pub(crate) fn bind_diagnostic_until_stop(
    addr: SocketAddr,
    error: &io::Error,
    deadline: Instant,
    stop: Option<&AtomicBool>,
    warn: impl FnOnce(&str),
) -> Option<io::Error> {
    if !address_in_use(error) && error.raw_os_error() != Some(10013) {
        return None;
    }
    if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
        return None;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return None;
    }
    let rows = snapshot_timeout_stop(&[addr], remaining.min(QUERY_TIMEOUT), stop);
    if stop.is_some_and(|s| s.load(Ordering::Acquire))
        && rows
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::Interrupted)
    {
        return None;
    }
    diagnose_snapshot(addr, error, rows, warn)
}

fn diagnose_snapshot(
    addr: SocketAddr,
    error: &io::Error,
    rows: io::Result<Vec<Listener>>,
    warn: impl FnOnce(&str),
) -> Option<io::Error> {
    match rows {
        Ok(rows) => {
            if let Some(row) = rows.iter().find(|row| row.overlaps(addr)) {
                return Some(row.conflict());
            }
            if error.raw_os_error() == Some(10013) {
                return Some(io::Error::new(
                    error.kind(),
                    format!(
                        "{addr}: Windows bağlantı noktasına erişimi reddetti / Windows denied the bind ({error}). Check port reservations and permissions."
                    ),
                ));
            }
            // No LISTEN owner: TIME_WAIT on an exclusive socket can clear on its own.
            None
        }
        Err(query) if address_in_use(error) => {
            // A WMI failure does not prove that a process owns this port.
            warn(&format!(
                "{addr}: port owner inspection failed ({query}); retrying the bind"
            ));
            None
        }
        Err(query) => Some(io::Error::new(
            error.kind(),
            format!(
                "{addr}: {error}. Bağlantı noktası sahibi okunamadı / Could not inspect port owner: {query}"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parser_distinguishes_empty_reports_from_incomplete_or_malformed_queries() {
        assert!(parse_listeners("END\r\n").unwrap().is_empty());
        for bad in [
            "",
            "0.0.0.0\t443\t4\tSystem\t\n",
            "garbage\nEND",
            "::1\teighty\t4\tSystem\t\nEND",
            "::1\t80\t?\t?\t\nEND",
        ] {
            assert!(parse_listeners(bad).is_err(), "{bad}");
        }
        for bad in [
            "A", "AAAAA", "==AA", "AA=A", "YQ==Yg==", "YR==", "YWJ=", "!!!!", "/w==", "AA==",
        ] {
            let report = format!("::1\t443\t4\tdiscordlane.exe\t\t\t{bad}\nEND");
            assert!(parse_listeners(&report).is_err(), "{bad}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn transports_the_full_command_and_parses_windows_executable_quoting() {
        assert!(
            LISTENERS.contains("ToBase64String([Text.Encoding]::UTF8.GetBytes($proc.CommandLine))")
        );
        let report = concat!(
            "::1\t443\t1\tdiscordlane.exe\t\tself\tIkM6XFByb2dyYW0gRmlsZXNcYnRnLmV4ZSIJcnVuCS0tbG9nLWZpbGUJIkM6XGfDvG5sw7xrCXllclxhLmxvZyIJLS1pbmNsdWRlLWJldGE=\r\n",
            "::1\t443\t2\tdiscordlane.exe\t\tself\tZGlzY29yZGxhbmUuZXhlCXJ1bgktLWh0dHAtcmVkaXJlY3Q=\r\n",
            "::1\t443\t3\tdiscordlane.exe\t\tself\tZGlzY29yZGxhbmUuZXhlIHJ1bg0Kc3RhdHVz\r\n",
            "::1\t443\t4\tdiscordlane.exe\t\tself\tZGlzY29yZGxhbmUuZXhl\r\nEND"
        );
        let rows = parse_listeners(report).unwrap();
        assert_eq!(
            windows_args(rows[0].args.as_deref().unwrap()),
            [
                "run",
                "--log-file",
                "C:\\günlük\tyer\\a.log",
                "--include-beta"
            ]
        );
        assert_eq!(rows[1].args.as_deref(), Some("run\t--http-redirect"));
        assert_eq!(rows[2].args.as_deref(), Some("run\r\nstatus"));
        assert_eq!(rows[3].args.as_deref(), Some(""));
        assert!(!rows[3].restricted_for(addr("[::1]:443"), None, false));
        for command in [
            "discordlane.exe \t run",
            "\"C:\\a b\\discordlane.exe\"\t run",
            "C:\\\"a b\"\\discordlane.exe run",
            "\"C:\\a b\\\" run",
            "\"\" run",
        ] {
            assert_eq!(after_executable(command), "run");
        }
        assert_eq!(
            after_executable(" discordlane.exe run"),
            "discordlane.exe run"
        );
        assert_eq!(after_executable("\"unterminated run"), "");
        assert_eq!(after_executable("discordlane.exe"), "");
    }

    #[cfg(windows)]
    #[test]
    fn wildcard_only_overlaps_the_same_address_family() {
        let rows = parse_listeners("::\t443\t4\tSystem\t\t\t\r\nEND").unwrap();
        assert!(
            verified(&rows, &[addr("127.77.0.1:443")])
                .unwrap()
                .is_empty()
        );
        let msg = verified(&rows, &[addr("[::1]:443")])
            .unwrap_err()
            .to_string();
        assert!(msg.contains("System (PID 4)"));
    }

    #[cfg(windows)]
    #[test]
    fn wildcard_foreign_owners_abort_and_http_conflicts_are_optional() {
        let v4 = addr("127.77.0.1:443");
        let v6 = addr("[::1]:443");
        for ip in ["0.0.0.0", "127.77.0.1", "::", "::1"] {
            let rows = parse_listeners(&format!(
                "{ip}\t443\t1234\thttpd.exe\tC:\\tools\\httpd.exe\t\t\nEND"
            ))
            .unwrap();
            let e = verified(&rows, &[v4, v6]).unwrap_err();
            assert!(e.to_string().contains("httpd.exe (PID 1234)"));
            assert!(!super::super::is_http_port_conflict(&e));
        }
        let rows =
            parse_listeners("0.0.0.0\t80\t3\tnginx.exe\t\t\t\n127.0.0.2\t443\t1\tother\t\t\t\nEND")
                .unwrap();
        assert!(verified(&rows, &[v4, v6]).unwrap().is_empty());
        let http = addr("127.77.0.1:80");
        let conflict = verified(&rows, &[v4, http]).unwrap_err();
        assert!(conflict.to_string().contains("--http-redirect"));
        assert!(super::super::is_http_port_conflict(&conflict));
        let row = owned(&rows, &[v4, http], Some("expected")).unwrap_err();
        assert!(super::super::is_http_port_conflict(
            &row.preflight_conflict()
        ));
        assert!(!super::super::is_http_port_conflict(&row.conflict()));
        let mut both = rows;
        both[1].address = v4;
        let conflict = verified(&both, &[http, v4]).unwrap_err();
        assert!(!super::super::is_http_port_conflict(&conflict));
        assert!(conflict.to_string().contains(":443"));
    }

    #[test]
    fn expired_bind_diagnostic_does_not_query_or_warn() {
        for error in [
            ErrorKind::AddrInUse.into(),
            io::Error::from_raw_os_error(10048),
            io::Error::from_raw_os_error(10013),
        ] {
            assert!(
                bind_diagnostic_until(addr("127.0.0.1:1"), &error, Instant::now(), |_| panic!(
                    "query attempted"
                ))
                .is_none()
            );
            let stopped = AtomicBool::new(true);
            assert!(
                bind_diagnostic_until_stop(
                    addr("127.0.0.1:1"),
                    &error,
                    Instant::now() + QUERY_TIMEOUT,
                    Some(&stopped),
                    |_| panic!("stopped query attempted")
                )
                .is_none()
            );
        }
    }

    #[test]
    fn missing_inspection_keeps_time_wait_retry_but_access_denied_is_terminal() {
        let addr = addr("127.77.0.1:443");
        let unavailable = || Err(io::Error::other("offline CIM fixture"));
        let mut warned = false;
        assert!(
            diagnose_snapshot(
                addr,
                &io::Error::from_raw_os_error(10048),
                unavailable(),
                |_| warned = true
            )
            .is_none()
        );
        assert!(warned);
        assert!(
            diagnose_snapshot(
                addr,
                &io::Error::from_raw_os_error(10013),
                unavailable(),
                |_| {}
            )
            .unwrap()
            .to_string()
            .contains("offline CIM fixture")
        );
    }

    #[cfg(windows)]
    #[test]
    fn ownership_checks_require_correct_args_and_one_pid() {
        let v4 = addr("127.77.0.1:443");
        let v6 = addr("[::1]:443");
        let path = r"C:\fixture\discordlane.exe";
        let mut rows = parse_listeners(&format!(
            "127.77.0.1\t443\t9\tdiscordlane.exe\t{path}\tself\tZGlzY29yZGxhbmUuZXhlIHJ1bg==\n::1\t443\t10\tdiscordlane.exe\t{path}\tself\tZGlzY29yZGxhbmUuZXhlIHJ1bg==\nEND"
        )).unwrap();
        assert!(check_active(&rows, &[v4, v6], Some(path), None, false).is_err());
        assert!(check_active(&rows, &[v4], Some(path), None, true).is_err());
        assert!(check_active(&rows, &[v4], Some(path), None, false).is_ok());
        rows[0].sid = "foreign".into();
        assert!(check_active(&rows, &[v4], Some(path), None, false).is_err());
        rows[0].sid = "self".into();
        rows[0].args = Some("status".into());
        assert!(check_active(&rows, &[v4], Some(path), None, false).is_err());
        rows[0].image = format!(r"{INSTALL_DIR}\discordlane.exe");
        rows[0].sid = "S-1-5-19".into();
        assert!(check_active(&rows, &[v4], None, Some("status"), false).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn hidden_discordlane_metadata_only_relaxes_status() {
        let v4 = addr("127.77.0.1:443");
        let mut rows = parse_listeners("127.77.0.1\t443\t9\tDISCORDLANE.EXE\t\t\t\nEND").unwrap();
        let status = |rows: &[Listener]| describe(rows, v4, None, DomainPolicy::default(), false);
        assert_eq!(
            status(&rows).unwrap(),
            "listening (discordlane.exe detected; full ownership check requires Administrator)"
        );
        assert!(verified(&rows, &[v4]).is_err());
        assert!(owned(&rows, &[v4], Some("run")).is_err());
        assert!(check_active(&rows, &[v4], None, None, false).is_err());
        assert!(describe(&rows, v4, None, DomainPolicy::default(), true).is_err());
        rows[0].sid = "self".into();
        assert!(status(&rows).unwrap().contains("Administrator"));
        rows[0].sid.clear();
        rows[0].name = "other.exe".into();
        assert!(
            status(&rows)
                .unwrap_err()
                .to_string()
                .contains("other.exe (PID 9)")
        );
    }

    #[cfg(windows)]
    #[test]
    fn restricted_status_checks_each_visible_field_and_rejects_overlaps() {
        let exact = addr("127.77.0.1:443");
        let manual = r"C:\fixture\discordlane.exe";
        let installed = format!(r"{INSTALL_DIR}\discordlane.exe");
        let service_args = super::super::task_arguments(
            std::path::Path::new(INSTALL_DIR),
            &super::super::InstallOptions {
                policy: DomainPolicy::default(),
                include_ipv6: false,
                http_redirect: false,
                split_mode: crate::config::SplitModeSelection::Auto,
            },
            crate::tls::SplitMode::FirstByte,
        );
        let status = |rows: &[Listener], elevated| {
            describe(rows, exact, Some(manual), DomainPolicy::default(), elevated)
        };
        let mut rows = parse_listeners("127.77.0.1\t443\t9\tdiscordlane.exe\t\t\t\nEND").unwrap();
        for (image, sid, args, compatible) in [
            ("", "S-1-5-19", None, true),
            ("", "S-1-5-19", Some(service_args.as_str()), true),
            (&installed, "S-1-5-19", None, true),
            (&installed, "", None, true),
            (manual, "self", None, true),
            (manual, "", Some("run --include-beta"), true),
            ("", "self", Some("run"), true),
            ("", "", Some("run"), true),
            (r"C:\wrong\discordlane.exe", "", None, false),
            (manual, "S-1-5-19", None, false),
            ("", "S-1-5-18", None, false),
            ("", "S-1-5-19", Some("run"), false),
            ("", "self", Some("status"), false),
            ("", "", Some("run --unknown"), false),
            // CDX-R2-10: Contradictory bind address arguments must be rejected in restricted status.
            ("", "", Some("run --bind 127.77.0.2:443"), false),
            ("", "self", Some("run --bind 127.77.0.2:443"), false),
        ] {
            rows[0].image = image.into();
            rows[0].sid = sid.into();
            rows[0].args = args.map(str::to_owned);
            assert_eq!(
                status(&rows, false).is_ok_and(|s| s.contains("Administrator")),
                compatible,
                "{rows:?}"
            );
            assert!(status(&rows, true).is_err());
            assert!(check_active(&rows, &[exact], Some(manual), None, false).is_err());
        }
        // CDX-R2-10: Observed IPv6 TLS endpoint requires matching `--bind-v6` when args are visible.
        let v6 = addr("[::1]:443");
        let mut v6_rows = parse_listeners("::1\t443\t9\tdiscordlane.exe\t\t\t\nEND").unwrap();
        v6_rows[0].args = Some("run".into());
        assert!(describe(&v6_rows, v6, Some(manual), DomainPolicy::default(), false).is_err());
        v6_rows[0].args = Some("run --bind-v6 [::1]:444".into());
        assert!(describe(&v6_rows, v6, Some(manual), DomainPolicy::default(), false).is_err());
        v6_rows[0].args = Some("run --bind-v6 [::1]:443".into());
        assert!(
            describe(&v6_rows, v6, Some(manual), DomainPolicy::default(), false)
                .unwrap()
                .contains("Administrator")
        );
        for ip in ["0.0.0.0", "::"] {
            let mut wildcard =
                parse_listeners(&format!("{ip}\t443\t15\tdiscordlane.exe\t\t\t\nEND")).unwrap();
            let wanted = if ip == "::" { addr("[::1]:443") } else { exact };
            assert!(!wildcard[0].restricted_for(wildcard[0].address, None, false));
            assert!(describe(&wildcard, wanted, None, DomainPolicy::default(), false).is_err());
            wildcard.push(Listener {
                address: wanted,
                pid: 9,
                name: "discordlane.exe".into(),
                image: String::new(),
                sid: "self".into(),
                args: None,
            });
            for _ in 0..2 {
                let e =
                    describe(&wildcard, wanted, None, DomainPolicy::default(), false).unwrap_err();
                assert!(e.to_string().contains("PID 15"));
                wildcard.reverse();
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn staged_status_accepts_only_pinned_identical_foreground_bytes() {
        use std::fs;
        let root = crate::test_dir("status-copy");
        let staged = root.join("private.exe");
        let image = root.join("discordlane.exe");
        let manual = staged.to_str();
        let bytes = vec![0x55; 8193];
        fs::write(&staged, &bytes).unwrap();
        fs::write(&image, &bytes).unwrap();
        let v4 = addr("127.77.0.1:443");
        let mut rows = parse_listeners(&format!(
            "127.77.0.1\t443\t1\tdiscordlane.exe\t{}\tself\tZGlzY29yZGxhbmUuZXhlIHJ1bg==\nEND",
            image.display()
        ))
        .unwrap();
        let status = |rows: &[Listener]| describe(rows, v4, manual, DomainPolicy::default(), false);
        assert_eq!(status(&rows).unwrap(), "listening (verified discordlane)");
        assert!(check_active(&rows, &[v4], manual, None, false).is_err());
        assert!(verified(&rows, &[v4]).is_err());
        assert!(owned(&rows, &[v4], Some("run")).is_err());
        rows[0].args = None;
        assert!(status(&rows).unwrap().contains("Administrator"));
        rows[0].args = Some("run".to_owned());
        rows[0].sid = "foreign".into();
        assert!(status(&rows).is_err());
        rows[0].sid = "self".into();
        let alias = root.join("alias");
        fs::hard_link(&image, &alias).unwrap();
        assert!(status(&rows).is_err());
        fs::remove_file(alias).unwrap();
        let mut changed = bytes;
        changed[8192] ^= 1;
        fs::write(&image, &changed).unwrap();
        assert!(status(&rows).is_err());
        fs::write(&image, b"short").unwrap();
        assert!(status(&rows).is_err());
        for len in [0, 16 * 1024 * 1024 + 1] {
            for path in [&staged, &image] {
                fs::File::create(path).unwrap().set_len(len).unwrap();
            }
            assert!(status(&rows).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn activation_requires_each_activated_http_endpoint_on_the_tls_pid() {
        let v4 = addr("127.77.0.1:443");
        let v6 = addr("[::1]:443");
        let path = r"C:\fixture\discordlane.exe";
        let row = |address| Listener {
            address,
            pid: 7,
            name: "discordlane.exe".into(),
            image: path.into(),
            sid: "self".into(),
            args: Some("run --bind-v6 [::1]:443 --http-redirect".into()),
        };
        let check = |rows: &[Listener], tls: &[SocketAddr]| {
            check_active(rows, tls, Some(path), None, false)
        };
        let mut rows = vec![row(v4), row(v6)];
        assert!(
            check(&rows, &[v4])
                .unwrap_err()
                .to_string()
                .contains("127.77.0.1:80")
        );
        rows.push(row(addr("127.77.0.1:80")));
        check(&rows, &[v4]).unwrap();
        assert!(
            check(&rows, &[v4, v6])
                .unwrap_err()
                .to_string()
                .contains("[::1]:80")
        );
        rows.push(row(addr("[::1]:80")));
        check(&rows, &[v4, v6]).unwrap();
        for i in [2, 3] {
            rows[i].pid = 8;
            assert!(
                check(&rows, &[v4, v6])
                    .unwrap_err()
                    .to_string()
                    .contains("PID 8")
            );
            rows[i].pid = 7;
            rows[i].sid = "foreign".into();
            assert!(check(&rows, &[v4, v6]).is_err());
            rows[i].sid = "self".into();
        }
        rows[2].address = addr("0.0.0.0:80");
        assert!(check(&rows, &[v4]).is_err());
        rows[0].args = Some("run".into());
        check(&rows, &[v4]).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn foreground_policy_uses_parsed_windows_arguments() {
        let v4 = addr("127.77.0.1:443");
        let path = r"C:\fixture\discordlane.exe";
        let mut rows = parse_listeners(&format!(
            "127.77.0.1\t443\t9\tdiscordlane.exe\t{path}\tself\tZGlzY29yZGxhbmUuZXhlIHJ1bg==\nEND"
        ))
        .unwrap();
        let beta = DomainPolicy { include_beta: true };
        for args in [
            "run",
            "run --log-file --include-beta",
            r#"run --log-file "a --include-beta b""#,
        ] {
            rows[0].args = Some(args.into());
            let msg = describe(&rows, v4, Some(path), beta, false).unwrap();
            assert!(msg.contains("beta disabled") && !msg.contains("Port in use"));
            assert!(check_active(&rows, &[v4], Some(path), None, true).is_err());
        }
        for args in [
            "run --include-beta",
            r#""run" --log-file "C:\test path\\" "--include-beta""#,
        ] {
            rows[0].args = Some(args.into());
            assert!(check_active(&rows, &[v4], Some(path), None, true).is_ok());
        }
        assert_eq!(
            windows_args(r#"run "" "a\"b" "a""b" C:\f"#),
            ["run", "", "a\"b", "a\"b", r"C:\f"]
        );
        rows[0].args = Some("run --include-beta --include-beta".into());
        assert!(check_active(&rows, &[v4], Some(path), None, false).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn windows_query_identifies_the_loopback_fixture_by_pid() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let rows = snapshot(&[addr]).unwrap();
        let owner = rows.iter().find(|row| row.address == addr).unwrap();
        assert_eq!(owner.pid, std::process::id());
        assert!(verified(&rows, &[addr]).is_err());
        for code in [10013, 10048] {
            let error = io::Error::from_raw_os_error(code);
            let diagnostic =
                bind_diagnostic_until(addr, &error, Instant::now() + QUERY_TIMEOUT, |_| {})
                    .unwrap()
                    .to_string();
            assert!(diagnostic.contains(&format!("PID {}", owner.pid)));
        }
    }

    #[cfg(windows)]
    #[test]
    fn readiness_checks_full_executable_path_and_exact_socket() {
        let v4 = addr("127.77.0.1:443");
        let v6 = addr("[::1]:443");
        let opts = super::super::InstallOptions {
            policy: Default::default(),
            include_ipv6: false,
            http_redirect: false,
            split_mode: crate::config::SplitModeSelection::Auto,
        };
        let args = super::super::task_arguments(
            std::path::Path::new(INSTALL_DIR),
            &opts,
            crate::tls::SplitMode::MidSni,
        );
        let mut rows = parse_listeners(&format!(
            "127.77.0.1\t443\t7\tdiscordlane.exe\t{INSTALL_DIR}\\DISCORDLANE.EXE\tS-1-5-19\t\nEND"
        ))
        .unwrap();
        rows[0].args = Some(args.clone());
        assert_eq!(verified(&rows, &[v4, v6]).unwrap(), vec![v4]);
        assert!(
            describe(&rows, v4, None, DomainPolicy { include_beta: true }, false)
                .unwrap()
                .contains("beta disabled")
        );
        let wildcard = parse_listeners("0.0.0.0\t443\t4\tSystem\t\t\t\nEND").unwrap();
        assert!(describe(&wildcard, v4, None, opts.policy, false).is_err());
        assert!(check_active(&wildcard, &[v4], None, Some(&args), false).is_err());
        rows.extend(wildcard);
        for _ in 0..2 {
            assert_eq!(
                describe(&rows, v4, None, opts.policy, false).unwrap(),
                "listening (verified discordlane)"
            );
            check_active(&rows, &[v4], None, Some(&args), false).unwrap();
            assert!(verified(&rows, &[v4]).is_err());
            assert!(owned(&rows, &[v4], Some(&args)).is_err());
            rows.reverse();
        }
        let impostor = parse_listeners(
            "127.77.0.1\t443\t8\tdiscordlane.exe\tC:\\elsewhere\\discordlane.exe\t\t\nEND",
        )
        .unwrap();
        assert!(verified(&impostor, &[v4]).is_err());
    }
}
