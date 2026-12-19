//! Hardened Windows installation, LOCAL SERVICE Task Scheduler registration,
//! Turkish-Windows-safe SID NTFS ACLs, uninstall, and safe WinDivert cleanup.

#[cfg(windows)]
mod driver;
#[cfg(windows)]
mod install_dir;
#[cfg(windows)]
mod task;
#[cfg(windows)]
use install_dir::{Directory, EXE, SAVED, Upgrade, XML};
mod ports;
#[cfg(windows)]
pub(crate) use ports::verify_for_on;
pub(crate) use ports::{address_in_use, bind_diagnostic_until_stop, status_listener};

use crate::config::{DomainPolicy, SplitModeSelection};
#[cfg(windows)]
use crate::hosts::{reconcile_ipv4_only_locked, update_locked};
use crate::probe::resolve_selection;
use crate::tls::SplitMode;
#[cfg(windows)]
use crate::win32::files::operation;
use crate::win32::{is_elevated, system32_dir};
#[cfg(windows)]
use crate::{safe_eprintln, safe_println};
use std::fs;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

pub const TASK_NAME: &str = "DiscordLane";
pub const INSTALL_DIR: &str = r"C:\ProgramData\discordlane";
const COPY_RETRY_WINDOW: Duration = Duration::from_secs(10);
// Allow for task launch, cache initialization and a final Windows query.
const LISTENER_READY_SECS: u64 = crate::forwarder::BIND_RETRY_WINDOW.as_secs() + 45;

/// Only a confirmed preflight HTTP conflict or a cleanly rolled-back HTTP-only
/// timeout permits the launcher to offer a retry without the redirector.
/// Typed marker for `install --http-redirect` exit code `3`: emitted ONLY for a confirmed
/// preflight HTTP port-80 conflict OR an HTTP-only listener startup timeout after a clean rollback.
#[derive(Debug)]
pub struct HttpPortConflict(pub String);
impl std::fmt::Display for HttpPortConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HttpPortConflict {}

pub fn is_http_port_conflict(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|e| e.is::<HttpPortConflict>())
}

#[cfg(windows)]
#[derive(Debug)]
struct ListenerTimeout(Vec<SocketAddr>);
#[cfg(windows)]
impl ListenerTimeout {
    fn http_only(error: &io::Error) -> bool {
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<Self>())
            .is_some_and(|Self(missing)| {
                !missing.is_empty() && missing.iter().all(|addr| addr.port() == 80)
            })
    }
}
#[cfg(windows)]
impl std::fmt::Display for ListenerTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "discordlane did not own the requested listeners within {LISTENER_READY_SECS}s: {:?}",
            self.0
        )
    }
}
#[cfg(windows)]
impl std::error::Error for ListenerTimeout {}

#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub policy: DomainPolicy,
    pub include_ipv6: bool,
    pub http_redirect: bool,
    pub split_mode: SplitModeSelection,
}

/// Generate a Task Scheduler 1.3 XML definition for LOCAL SERVICE (S-1-5-19) with:
/// - RequiredPrivileges = SeChangeNotifyPrivilege (drops SeImpersonatePrivilege!)
/// - ExecutionTimeLimit = PT0S (no 72-hour kill!)
/// - Priority = 5 (Normal — never CPU-starved by Valorant)
/// - Boot trigger + 5-minute repeating watchdog trigger
/// - MultipleInstancesPolicy = IgnoreNew
pub fn build_task_xml(exe_path: &Path, work_dir: &Path, args: &str) -> String {
    let exe = xml_escape(&exe_path.to_string_lossy());
    let dir = xml_escape(&work_dir.to_string_lossy());
    let escaped_args = xml_escape(args);

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>DiscordLane zero-driver local TLS record forwarder for Discord</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT5M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-19</UserId>
      <RunLevel>LeastPrivilege</RunLevel>
      <RequiredPrivileges>
        <Privilege>SeChangeNotifyPrivilege</Privilege>
      </RequiredPrivileges>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{escaped_args}</Arguments>
      <WorkingDirectory>{dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#
    )
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn encode_utf16le_bom(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + s.len() * 2);
    bytes.extend_from_slice(&[0xff, 0xfe]);
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

#[cfg(windows)]
fn run_sys_cmd(exe_rel_in_system32: &str, args: &[&str]) -> io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    // L2: Resolve executables from GetSystemDirectoryW rather than mutable %SystemRoot%.
    let sys32 = system32_dir()?;
    let exe = sys32.join(exe_rel_in_system32);
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(&sys32)
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null());

    // L2: Lock PSModulePath to System32 modules when running elevated PowerShell.
    if exe_rel_in_system32
        .to_ascii_lowercase()
        .ends_with("powershell.exe")
    {
        cmd.env(
            "PSModulePath",
            sys32.join(r"WindowsPowerShell\v1.0\Modules"),
        );
    }

    cmd.output()
}

fn install_addresses(opts: &InstallOptions) -> Vec<SocketAddr> {
    let mut required = Vec::new();
    for port in [443, 80] {
        if port == 80 && !opts.http_redirect {
            continue;
        }
        required.push((Ipv4Addr::new(127, 77, 0, 1), port).into());
        if opts.include_ipv6 {
            required.push((Ipv6Addr::LOCALHOST, port).into());
        }
    }
    required
}

fn task_arguments(root: &Path, opts: &InstallOptions, mode: SplitMode) -> String {
    let mut run_args = format!(
        "run --bind 127.77.0.1:443 --split-mode {} --cache-file \"{}\" --log-file \"{}\"",
        mode.as_str(),
        root.join(r"state\lkg.cache").display(),
        root.join(r"logs\discordlane.log").display(),
    );
    if opts.include_ipv6 {
        run_args.push_str(" --bind-v6 [::1]:443");
    }
    if opts.http_redirect {
        run_args.push_str(" --http-redirect");
    }
    if opts.policy.include_beta {
        run_args.push_str(" --include-beta");
    }
    run_args
}

#[cfg(windows)]
pub fn install(opts: InstallOptions) -> io::Result<()> {
    if !is_elevated() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "discordlane install requires Administrator privileges",
        ));
    }

    // Pin the running executable before the potentially slow probe so a concurrent writer
    // cannot substitute the binary at `current_exe()` before staging.
    let exe_path = std::env::current_exe()?;
    let mut self_exe = crate::win32::files::pin(&exe_path, false, false)?;
    let self_id = crate::win32::files::identity(&self_exe, false)?;

    let required = install_addresses(&opts);
    ports::installed_listeners(&required)?;
    let mode = resolve_selection(opts.split_mode)?;
    // Recheck under the cross-process lock after the potentially slow probe.
    let guard = operation()?;
    ports::installed_listeners(&required)?;
    let root = Path::new(INSTALL_DIR);
    let old = task::query()?;
    if let Some(t) = &old {
        ports::ready(&required, &t.args)?;
    }
    let mut dir = Directory::open(root, true)?
        .ok_or_else(|| io::Error::other("install directory unavailable"))?;
    dir.clean_leftovers(false)?;
    if old.is_some() && dir.exe_id.is_none() {
        return Err(io::Error::other(
            "registered task has no verified executable",
        ));
    }
    let args = task_arguments(root, &opts, mode);
    let xml = build_task_xml(&root.join(EXE), root, &args);
    let mut upgrade = Upgrade::new(root, dir.exe_id);
    if let Err(e) = upgrade.prepare(
        &mut self_exe,
        self_id,
        &xml,
        old.as_ref().map(|t| t.xml.as_str()),
    ) {
        let cleanup_err = upgrade.finish().err();
        return Err(match cleanup_err {
            Some(ce) => io::Error::other(format!("{e}; staging cleanup also failed: {ce}")),
            None => e,
        });
    }
    let v6 = apply_upgrade(
        &mut WindowsTasks,
        old.as_ref(),
        &args,
        &mut upgrade,
        || {
            dir.inspect(false)?;
            dir.check_exe()
        },
        || {
            let v6 = wait_for_listeners(&required, opts.include_ipv6, &args)?;
            update_locked(Some((opts.policy, v6)), &guard)?;
            Ok(v6)
        },
        || reconcile_ipv4_only_locked(&guard),
    )?;
    safe_println!(
        "Installed {TASK_NAME} as LOCAL SERVICE at {INSTALL_DIR} and activated hosts (mode={}, IPv6={v6}).",
        mode.as_str()
    );
    Ok(())
}

#[cfg(windows)]
trait Tasks {
    fn query(&self) -> io::Result<Option<task::Task>>;
    fn register(&mut self, xml: &Path, expected_existing: Option<&str>) -> io::Result<()>;
    fn stop(&mut self, args: &str) -> io::Result<()>;
    fn run(&mut self) -> io::Result<()>;
    fn delete(&mut self, args: &str) -> io::Result<()>;
    fn verify_restore(&self, args: &str) -> io::Result<bool>;
}
#[cfg(windows)]
struct WindowsTasks;
#[cfg(windows)]
impl Tasks for WindowsTasks {
    fn query(&self) -> io::Result<Option<task::Task>> {
        task::query()
    }
    fn register(&mut self, xml: &Path, expected_existing: Option<&str>) -> io::Result<()> {
        task::register(xml, expected_existing)
    }
    fn stop(&mut self, args: &str) -> io::Result<()> {
        task::stop(args)
    }
    fn run(&mut self) -> io::Result<()> {
        task::run()
    }
    fn delete(&mut self, args: &str) -> io::Result<()> {
        task::delete(args)
    }
    fn verify_restore(&self, args: &str) -> io::Result<bool> {
        let opts = restore_options(args);
        wait_for_listeners(&install_addresses(&opts), opts.include_ipv6, args)
    }
}

#[cfg(windows)]
fn restore_options(args: &str) -> InstallOptions {
    // Task queries accept only the canonical argument strings built by task_arguments.
    InstallOptions {
        include_ipv6: args.contains("--bind-v6"),
        http_redirect: args.contains("--http-redirect"),
        policy: DomainPolicy {
            include_beta: args.contains("--include-beta"),
        },
        split_mode: SplitModeSelection::Auto,
    }
}

#[cfg(windows)]
fn apply_upgrade(
    tasks: &mut impl Tasks,
    old: Option<&task::Task>,
    args: &str,
    upgrade: &mut Upgrade<'_>,
    recheck: impl FnOnce() -> io::Result<()>,
    activate: impl FnOnce() -> io::Result<bool>,
    reconcile_hosts: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    let root = upgrade.root;
    let mut registered_new = false;
    let change = (|| {
        if let Some(previous) = old {
            tasks.stop(&previous.args)?;
        }
        recheck()?;
        upgrade.switch()?;
        tasks.register(&root.join(XML), old.map(|t| t.args.as_str()))?;
        registered_new = true;
        let registered = tasks
            .query()?
            .ok_or_else(|| io::Error::other("task registration missing"))?;
        if registered.args != args {
            return Err(io::Error::other("wrong task arguments"));
        }
        tasks.run()?;
        activate()
    })();
    let v6 = match change {
        Ok(v6) => v6,
        Err(original) => {
            let rollback = (|| -> io::Result<()> {
                let current = tasks.query()?;
                if let Some(current) = &current {
                    let matches_old = old.is_some_and(|t| t.args == current.args);
                    if !matches_old && !(registered_new && current.args == args) {
                        return Err(io::Error::other(
                            "task changed unexpectedly during rollback",
                        ));
                    }
                    if registered_new {
                        tasks.stop(&current.args)?;
                        if old.is_none() {
                            tasks.delete(&current.args)?;
                        }
                    }
                }
                upgrade.revert()?;
                if let Some(previous) = old {
                    tasks.register(&root.join(SAVED), current.as_ref().map(|t| t.args.as_str()))?;
                    let restored = tasks
                        .query()?
                        .ok_or_else(|| io::Error::other("restored task missing"))?;
                    if restored.args != previous.args {
                        return Err(io::Error::other("task restore verification failed"));
                    }
                    if previous.running {
                        if !restored.running {
                            tasks.run()?;
                        }
                        let v6 = tasks.verify_restore(&previous.args)?;
                        let opts = restore_options(&previous.args);
                        if opts.include_ipv6 && !v6 {
                            safe_eprintln!(
                                "Warning: rollback restored IPv4 only. Removing any stale IPv6 hosts mappings."
                            );
                            reconcile_hosts().map_err(|e| {
                                io::Error::other(format!(
                                    "could not reconcile IPv4-only hosts during rollback: {e}"
                                ))
                            })?;
                        }
                    }
                }
                upgrade.finish()
            })();
            return Err(match rollback {
                Ok(()) if ListenerTimeout::http_only(&original) => io::Error::new(
                    ErrorKind::TimedOut,
                    HttpPortConflict(format!(
                        "{original}; rolled back installation. --http-redirect olmadan tekrar deneyin. / Retry without --http-redirect."
                    )),
                ),
                Ok(()) => io::Error::other(format!("{original}; rolled back installation")),
                Err(e) => io::Error::other(format!(
                    "{original}; rollback incomplete ({e}); inspect saved files in {}",
                    root.display()
                )),
            });
        }
    };
    upgrade.finish().map_err(|e| {
        io::Error::other(format!(
            "installed, but could not remove staging files: {e}"
        ))
    })?;
    Ok(v6)
}

#[cfg(windows)]
fn wait_for_listeners(required: &[SocketAddr], include_ipv6: bool, args: &str) -> io::Result<bool> {
    let started = Instant::now();
    let timeout = Duration::from_secs(LISTENER_READY_SECS);
    let v6_tls = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
    let mut warned = false;
    loop {
        // A successful TCP connection alone cannot identify the program accepting it.
        let owned = ports::starting_listeners(required, args)?;
        let missing: Vec<_> = required
            .iter()
            .copied()
            .filter(|a| !owned.contains(a))
            .collect();
        if missing.is_empty() {
            return Ok(include_ipv6);
        }
        let expired = started.elapsed() >= timeout;
        if missing.contains(&v6_tls) && missing.iter().all(SocketAddr::is_ipv6) {
            let unavailable = TcpStream::connect_timeout(&v6_tls, Duration::from_millis(150))
                .is_err_and(|e| matches!(e.raw_os_error(), Some(10047 | 10049 | 10051)));
            if unavailable || expired {
                safe_eprintln!(
                    "IPv6 dinleyicisi kullanılamıyor / IPv6 listener unavailable ({missing:?}). Activating IPv4 hosts entries only."
                );
                return Ok(false);
            }
        }
        if expired {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                ListenerTimeout(missing),
            ));
        }
        if !warned && started.elapsed() >= Duration::from_secs(5) {
            safe_eprintln!(
                "Waiting for discordlane to own {missing:?} (TIME_WAIT after an upgrade can take up to 4 min)..."
            );
            warned = true;
        }
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(windows)]
pub fn uninstall() -> io::Result<()> {
    if !is_elevated() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "discordlane uninstall requires Administrator privileges",
        ));
    }
    let guard = operation()?;
    let root = Path::new(INSTALL_DIR);
    let previous = task::query()?;
    let dir_res = Directory::open(root, false).and_then(|dir| {
        if let Some(d) = &dir {
            d.check_exe()?;
        }
        Ok(dir)
    });
    remove_verified(
        &mut WindowsTasks,
        previous.as_ref(),
        || update_locked(None, &guard),
        || match dir_res {
            Ok(Some(dir)) => dir.remove().map_err(|e| {
                io::Error::other(format!(
                    "partial uninstall: {e}; close installed EXE and retry from the release ZIP"
                ))
            }),
            Ok(None) => Ok(()),
            Err(e) => Err(io::Error::other(format!(
                "hosts and scheduled task were removed, but installation directory was kept for manual review: {e}"
            ))),
        },
    )?;
    safe_println!("Removed {TASK_NAME} and restored hosts.");
    Ok(())
}

#[cfg(windows)]
fn remove_verified(
    tasks: &mut impl Tasks,
    previous: Option<&task::Task>,
    disable: impl FnOnce() -> io::Result<()>,
    remove: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    disable()?;
    if let Some(t) = previous {
        tasks.stop(&t.args)?;
        tasks.delete(&t.args)?;
    }
    if tasks.query()?.is_some() {
        return Err(io::Error::other(
            "task remains registered; keeping installation files",
        ));
    }
    remove()
}

#[cfg(windows)]
pub fn cleanup_windivert() -> io::Result<()> {
    if !is_elevated() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "cleanup-windivert requires Administrator",
        ));
    }
    let _guard = operation()?;
    driver::cleanup()
}

#[cfg(not(windows))]
pub fn install(_: InstallOptions) -> io::Result<()> {
    Err(io::Error::new(ErrorKind::Unsupported, "Windows only"))
}
#[cfg(not(windows))]
pub fn uninstall() -> io::Result<()> {
    Err(io::Error::new(ErrorKind::Unsupported, "Windows only"))
}
#[cfg(not(windows))]
pub fn cleanup_windivert() -> io::Result<()> {
    Err(io::Error::new(ErrorKind::Unsupported, "Windows only"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_install_serializes_only_the_concrete_mode_and_requested_ports() {
        let mut opts = InstallOptions {
            split_mode: SplitModeSelection::Auto,
            http_redirect: true,
            include_ipv6: true,
            policy: DomainPolicy { include_beta: true },
        };
        let args = task_arguments(Path::new(INSTALL_DIR), &opts, SplitMode::FirstByte);
        assert!(args.contains("--split-mode first-byte"));
        assert!(!args.contains("auto"));
        for flag in ["--http-redirect", "--bind-v6 [::1]:443", "--include-beta"] {
            assert!(args.contains(flag));
        }
        assert_eq!(install_addresses(&opts).len(), 4);
        opts.include_ipv6 = false;
        opts.http_redirect = false;
        assert_eq!(
            install_addresses(&opts),
            vec!["127.77.0.1:443".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn readiness_includes_task_launch_and_query_margin() {
        assert!(
            Duration::from_secs(LISTENER_READY_SECS)
                > crate::forwarder::BIND_RETRY_WINDOW + Duration::from_secs(12)
        );
    }
    #[test]
    fn task_xml_enforces_security_and_liveness_invariants() {
        let xml = build_task_xml(
            Path::new(r"C:\ProgramData\discordlane\discordlane.exe"),
            Path::new(r"C:\ProgramData\discordlane"),
            "run --bind 127.77.0.1:443",
        );
        assert!(xml.contains("<UserId>S-1-5-19</UserId>"));
        assert!(xml.contains("<Privilege>SeChangeNotifyPrivilege</Privilege>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<Priority>5</Priority>"));
        assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
        assert!(xml.contains("<Interval>PT5M</Interval>"));
        assert!(xml.contains("<BootTrigger>"));

        let encoded = encode_utf16le_bom(&xml);
        assert_eq!(&encoded[..2], &[0xff, 0xfe]);
    }
}
