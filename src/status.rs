use crate::config::DomainPolicy;
use crate::doh::{ENDPOINTS, test_endpoint};
use crate::win32::system32_dir;
use crate::{safe_eprintln, safe_println};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const BEGIN: &str = "# BEGIN discordlane";
const END: &str = "# END discordlane";

fn hosts_status(text: &str, policy: DomainPolicy) -> io::Result<String> {
    let mut inside = false;
    let mut found = false;
    let mut ipv4 = BTreeSet::new();
    let mut ipv6 = BTreeSet::new();
    for line in text.trim_start_matches('\u{feff}').lines().map(str::trim) {
        match line {
            BEGIN if !found => {
                found = true;
                inside = true;
            }
            END if inside => inside = false,
            BEGIN | END => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "duplicate or misplaced hosts marker",
                ));
            }
            _ if inside => {
                let mut fields = line
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .split_ascii_whitespace();
                let mapped = match fields.next() {
                    Some("127.77.0.1") => &mut ipv4,
                    Some("::1") => &mut ipv6,
                    _ => continue,
                };
                mapped.extend(fields.map(str::to_ascii_lowercase));
            }
            _ => (),
        }
    }
    if inside {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "missing END hosts marker",
        ));
    }
    if !found {
        return Ok("absent".into());
    }
    let count =
        |mapped: &BTreeSet<String>| policy.hosts().filter(|name| mapped.contains(*name)).count();
    let total = policy.hosts().count();
    Ok(format!(
        "present ({}/{total} policy hosts mapped to IPv4 loopback; {}/{total} to IPv6 loopback)",
        count(&ipv4),
        count(&ipv6)
    ))
}

fn read_hosts(path: &Path, policy: DomainPolicy) -> io::Result<String> {
    const LIMIT: u64 = 32 * 1024 * 1024;
    let mut bytes = Vec::new();
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "hosts file exceeds 32 MiB",
        ));
    }
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let le = bytes[0] == 0xff;
        let (chunks, remainder) = bytes[2..].as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "truncated UTF-16 hosts file",
            ));
        }
        let words = chunks
            .iter()
            .map(|&b| {
                if le {
                    u16::from_le_bytes(b)
                } else {
                    u16::from_be_bytes(b)
                }
            })
            .collect::<Vec<_>>();
        return hosts_status(&String::from_utf16_lossy(&words), policy);
    }
    hosts_status(&String::from_utf8_lossy(&bytes), policy)
}

pub(crate) fn read_windows(sys32: &Path, script: &str) -> io::Result<String> {
    read_windows_timeout(sys32, script, Duration::from_secs(12))
}

pub(crate) fn read_windows_timeout(
    sys32: &Path,
    script: &str,
    timeout: Duration,
) -> io::Result<String> {
    read_windows_timeout_stop(sys32, script, timeout, None)
}

#[cfg(windows)]
pub(crate) fn read_windows_timeout_stop(
    sys32: &Path,
    script: &str,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> io::Result<String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    let start = Instant::now();
    let timed_out = || io::Error::new(ErrorKind::TimedOut, "local Windows query timed out");
    if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
        return Err(io::Error::new(
            ErrorKind::Interrupted,
            "local Windows query cancelled",
        ));
    }
    if timeout.is_zero() {
        return Err(timed_out());
    }
    let exe = sys32.join(r"WindowsPowerShell\v1.0\powershell.exe");
    // Windows PowerShell can add module directories at startup despite the inherited value.
    let script = format!(
        r"$env:PSModulePath=[Environment]::SystemDirectory+'\WindowsPowerShell\v1.0\Modules'; {script}"
    );
    let mut child = Command::new(exe)
        .current_dir(sys32)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ])
        .env(
            "PSModulePath",
            sys32.join(r"WindowsPowerShell\v1.0\Modules"),
        )
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    fn drain(mut pipe: impl Read) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
    // Drain both pipes while the child runs. A long process path can fill a pipe
    // before PowerShell exits, even when the ownership query itself is fast.
    // R4-6: Use `spawn_scoped` so an OS thread-creation failure returns `io::Error`
    // cleanly (after killing/reaping the child) rather than panicking past rollback.
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (status, stdout, stderr) = std::thread::scope(|scope| -> io::Result<_> {
        let out = match std::thread::Builder::new()
            .name("discordlane-win-stdout".into())
            .spawn_scoped(scope, move || drain(stdout))
        {
            Ok(h) => h,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        let err = match std::thread::Builder::new()
            .name("discordlane-win-stderr".into())
            .spawn_scoped(scope, move || drain(stderr))
        {
            Ok(h) => h,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out.join();
                return Err(e);
            }
        };
        let status = loop {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    ErrorKind::Interrupted,
                    "local Windows query cancelled",
                ));
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < timeout => {
                    std::thread::sleep(
                        Duration::from_millis(40).min(timeout.saturating_sub(start.elapsed())),
                    );
                }
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(result.err().unwrap_or_else(timed_out));
                }
            }
        };
        let out_bytes = out
            .join()
            .map_err(|_| io::Error::other("Windows query stdout reader failed"))??;
        let err_bytes = err
            .join()
            .map_err(|_| io::Error::other("Windows query stderr reader failed"))??;
        Ok((status, out_bytes, err_bytes))
    })?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "Windows query failed ({status}) {}",
            String::from_utf8_lossy(&stderr).trim()
        )));
    }
    let value = String::from_utf8_lossy(&stdout).trim().to_owned();
    if value.is_empty() {
        return Err(io::Error::other("Windows query returned no status"));
    }
    Ok(value)
}
#[cfg(not(windows))]
pub(crate) fn read_windows_timeout_stop(
    _: &Path,
    _: &str,
    _: Duration,
    _: Option<&AtomicBool>,
) -> io::Result<String> {
    Err(io::Error::new(ErrorKind::Unsupported, "Windows only"))
}

const TASK_QUERY: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    $svc = New-Object -ComObject 'Schedule.Service'
    $svc.Connect()
    $folder = $svc.GetFolder('\')
    try { $task = $folder.GetTask('DiscordLane') }
    catch {
        if ($_.Exception.GetBaseException().HResult -eq -2147024891) { 'unreadable-access-denied'; exit 0 }
        if ($_.Exception.GetBaseException().HResult -in -2147024894,-2147024893) { 'absent'; exit 0 }
        throw
    }
    $states = @('unknown','disabled','queued','ready','running')
    $rawState = $task.GetType().InvokeMember('State', [Reflection.BindingFlags]::GetProperty, $null, $task, $null)
    if ($null -eq $rawState) { throw 'Missing Task Scheduler state' }
    $state = [int]$rawState
    if ($state -lt 0 -or $state -ge $states.Length) { throw 'Unknown Task Scheduler state' }
    $states[$state]
} catch {
    if ($_.Exception.GetBaseException().HResult -eq -2147024891) { 'unreadable-access-denied'; exit 0 }
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"#;

fn task_status(value: String, elevated: bool) -> io::Result<String> {
    match value.as_str() {
        "unreadable-access-denied" if !elevated => {
            Ok("restricted (run as Administrator to inspect)".into())
        }
        "unreadable-access-denied" => Err(ErrorKind::PermissionDenied.into()),
        "absent" | "unknown" | "disabled" | "queued" | "ready" | "running" => Ok(value),
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid task status",
        )),
    }
}

const DRIVER_QUERY: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    foreach ($name in @('WinDivert','WinDivert14')) {
        $driver = CimCmdlets\Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='$name'"
        if ($null -eq $driver) { '{0} driver: absent' -f $name } else { '{0} driver: {1} (startup: {2})' -f $name,$driver.State,$driver.StartMode }
    }
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"#;

/// Report missing items as observations, and failed inspection separately.
pub fn print_status(policy: DomainPolicy) -> bool {
    let sys32 = system32_dir();
    let get_sys32 = || match &sys32 {
        Ok(p) => Ok(p.as_path()),
        Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
    };
    // Independent local inspections share wall-clock time while retaining a stable display order.
    // R5-8: Use fallible `Builder::spawn_scoped` so OS thread-creation failures report diagnostics
    // cleanly with exit code 1 instead of panicking.
    let checks = std::thread::scope(|scope| {
        [
            (
                "127.77.0.1:443",
                std::thread::Builder::new().spawn_scoped(scope, || {
                    crate::windows_service::status_listener(
                        SocketAddr::from((Ipv4Addr::new(127, 77, 0, 1), 443)),
                        policy,
                    )
                }),
            ),
            (
                "[::1]:443",
                std::thread::Builder::new().spawn_scoped(scope, || {
                    crate::windows_service::status_listener(
                        SocketAddr::from((Ipv6Addr::LOCALHOST, 443)),
                        policy,
                    )
                }),
            ),
            (
                "hosts block",
                std::thread::Builder::new().spawn_scoped(scope, || {
                    read_hosts(&crate::hosts::system_hosts_path()?, policy)
                }),
            ),
            (
                "DiscordLane task",
                std::thread::Builder::new().spawn_scoped(scope, || {
                    task_status(
                        read_windows(get_sys32()?, TASK_QUERY)?,
                        crate::win32::is_elevated(),
                    )
                }),
            ),
            (
                "Drivers",
                std::thread::Builder::new().spawn_scoped(scope, || {
                    get_sys32().and_then(|p| read_windows(p, DRIVER_QUERY))
                }),
            ),
        ]
        .map(|(label, job)| {
            (
                label,
                match job {
                    Ok(handle) => handle
                        .join()
                        .unwrap_or_else(|_| Err(io::Error::other("local inspection failed"))),
                    Err(e) => Err(e),
                },
            )
        })
    });
    report_checks(checks)
}

fn report_checks<'a>(checks: impl IntoIterator<Item = (&'a str, io::Result<String>)>) -> bool {
    let mut ok = true;
    for (label, result) in checks {
        match result {
            Ok(value) if label == "Drivers" => safe_println!("{value}"),
            Ok(value) => safe_println!("{label}: {value}"),
            Err(e) => {
                safe_println!("{label}: unknown ({e})");
                ok = false;
            }
        }
    }
    ok
}

/// Check every configured origin live, even if the primary succeeds.
pub fn print_doh_test(name: &str, policy: DomainPolicy) -> bool {
    safe_println!(
        "Hostname: {name} (Discord policy: {})",
        if policy.allows(name) {
            "included"
        } else {
            "outside"
        }
    );
    std::thread::scope(|scope| {
        let jobs = ENDPOINTS.map(|endpoint| {
            let job = std::thread::Builder::new().spawn_scoped(scope, move || {
                let start = Instant::now();
                let result = test_endpoint(endpoint, name);
                (start.elapsed(), result)
            });
            (endpoint, job)
        });
        let mut ok = true;
        for (endpoint, job) in jobs {
            let (duration, result) = match job {
                Ok(handle) => match handle.join() {
                    Ok(res) => res,
                    Err(_) => {
                        safe_eprintln!(
                            "{} {}: DoH worker failed",
                            endpoint.provider,
                            endpoint.address()
                        );
                        ok = false;
                        continue;
                    }
                },
                Err(e) => {
                    safe_println!(
                        "{} {}: failed (worker thread creation failed: {e})",
                        endpoint.provider,
                        endpoint.address()
                    );
                    ok = false;
                    continue;
                }
            };
            let target = format!(
                "{} {} ({} ms)",
                endpoint.provider,
                endpoint.address(),
                duration.as_millis()
            );
            match result {
                Ok(answer) => safe_println!(
                    "{target}: TTL {}s, {}",
                    answer.ttl_seconds,
                    answer
                        .addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Err(e) => {
                    safe_println!("{target}: failed ({e})");
                    ok = false;
                }
            }
        }
        ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absent_and_complete_blocks() {
        let p = DomainPolicy::default();
        assert_eq!(hosts_status("# unrelated", p).unwrap(), "absent");
        let text = format!(
            "\u{feff}{BEGIN}\r\n127.77.0.1 DISCORD.COM updates.discord.com # note\r\n{END}\r\n"
        );
        assert_eq!(
            hosts_status(&text, p).unwrap(),
            "present (2/16 policy hosts mapped to IPv4 loopback; 0/16 to IPv6 loopback)"
        );
        assert!(
            hosts_status(&text, DomainPolicy { include_beta: true })
                .unwrap()
                .contains("2/18")
        );
    }
    #[test]
    fn counts_each_family_once_per_policy_host_inside_the_block() {
        let p = DomainPolicy::default();
        let text = format!(
            "::1 discord.com\n{BEGIN}\n::1 Updates.Discord.Com updates.discord.com other.org # discord.com\n{END}"
        );
        assert_eq!(
            hosts_status(&text, p).unwrap(),
            "present (0/16 policy hosts mapped to IPv4 loopback; 1/16 to IPv6 loopback)"
        );
        let full = String::from_utf8(crate::hosts::render_block(p, true)).unwrap();
        assert_eq!(
            hosts_status(&full, p).unwrap(),
            "present (16/16 policy hosts mapped to IPv4 loopback; 16/16 to IPv6 loopback)"
        );
    }

    #[test]
    fn restricted_task_is_an_observation_only_for_a_standard_token() {
        let marker = "unreadable-access-denied";
        let (_, outer_catch) = TASK_QUERY.rsplit_once("} catch {").unwrap();
        assert!(outer_catch.contains("HResult -eq -2147024891"));
        assert!(outer_catch.contains("'unreadable-access-denied'; exit 0"));
        assert!(outer_catch.contains("exit 1"));
        assert!(
            TASK_QUERY.contains("InvokeMember('State', [Reflection.BindingFlags]::GetProperty")
        );
        #[cfg(windows)]
        {
            // CDX-R2-8: A throwing or null State property getter must NEVER be silently
            // converted into 0 ("unknown") by Windows PowerShell 5.1.
            let sys32 = system32_dir().unwrap();
            let suffix = TASK_QUERY.split_once("$states = ").unwrap().1;
            let denied_script = format!(
                "$ErrorActionPreference = 'Stop'\n\
                Add-Type -TypeDefinition 'public class DiscordLaneDeniedTask {{ public int State {{ get {{ throw new System.UnauthorizedAccessException(); }} }} }}'\n\
                $task = [DiscordLaneDeniedTask]::new()\n\
                try {{\n\
                $states = {suffix}"
            );
            let out = read_windows(&sys32, &denied_script).unwrap();
            assert_eq!(out, "unreadable-access-denied");
            assert_eq!(
                task_status(out, true).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            let null_script = format!(
                "$ErrorActionPreference = 'Stop'\n\
                Add-Type -TypeDefinition 'public class DiscordLaneNullTask {{ public object State {{ get {{ return null; }} }} }}'\n\
                $task = [DiscordLaneNullTask]::new()\n\
                try {{\n\
                $states = {suffix}"
            );
            assert!(read_windows(&sys32, &null_script).is_err());
        }
        let task = task_status(marker.into(), false).unwrap();
        assert_eq!(task, "restricted (run as Administrator to inspect)");
        assert!(report_checks([("task", Ok(task))]));
        assert_eq!(
            task_status(marker.into(), true).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(!report_checks([(
            "task",
            task_status("garbage".into(), false)
        )]));
        for failure in [
            ("hosts", hosts_status(BEGIN, DomainPolicy::default())),
            ("listener", Err(ErrorKind::AddrInUse.into())),
            ("Drivers", Err(io::Error::other("CIM failure"))),
            ("task", Err(io::Error::other("COM failure"))),
        ] {
            assert!(!report_checks([
                failure,
                ("task", task_status(marker.into(), false))
            ]));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_query_resets_module_path_and_limits_runtime() {
        let sys32 = system32_dir().unwrap();
        let actual = read_windows(&sys32, "$env:PSModulePath").unwrap();
        assert!(
            actual.eq_ignore_ascii_case(
                &sys32
                    .join(r"WindowsPowerShell\v1.0\Modules")
                    .to_string_lossy()
            ),
            "{actual}"
        );
        for timeout in [Duration::ZERO, Duration::from_millis(50)] {
            let e = read_windows_timeout(&sys32, "[Threading.Thread]::Sleep(5000)", timeout)
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::TimedOut);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_query_cancels_promptly_when_stop_is_set() {
        let sys32 = system32_dir().unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_trigger = std::sync::Arc::clone(&stop);
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            stop_trigger.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let err = read_windows_timeout_stop(
            &sys32,
            "[Threading.Thread]::Sleep(10000)",
            Duration::from_secs(10),
            Some(&stop),
        )
        .unwrap_err();
        killer.join().unwrap();
        assert_eq!(err.kind(), ErrorKind::Interrupted);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "read_windows_timeout_stop did not cancel promptly: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn malformed_marker_sequences_are_reported() {
        for s in [
            BEGIN.to_owned(),
            END.to_owned(),
            format!("{BEGIN}\n{BEGIN}\n{END}"),
            format!("{BEGIN}\n{END}\n{BEGIN}\n{END}"),
        ] {
            assert!(hosts_status(&s, DomainPolicy::default()).is_err());
        }
    }

    #[test]
    fn offline_driver_query_covers_both_cleanup_names() {
        assert!(DRIVER_QUERY.contains("@('WinDivert','WinDivert14')"));
        assert!(DRIVER_QUERY.contains("{0} driver: absent"));
    }
}
