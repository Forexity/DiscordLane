//! Validate both service objects before changing either. Hold the SCM handles until deletion.
use super::run_sys_cmd;
use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr;

const SERVICE_KERNEL_DRIVER: u32 = 1;
const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_STOPPED: u32 = 1;
const SERVICE_STOP_PENDING: u32 = 3;
const NAMES: [&str; 2] = ["WinDivert", "WinDivert14"];
type Raw = *mut c_void;
#[repr(C)]
struct Config {
    kind: u32,
    start: u32,
    error: u32,
    path: *const u16,
    group: *const u16,
    tag: u32,
    dependencies: *const u16,
    account: *const u16,
    display: *const u16,
}
#[repr(C)]
#[derive(Default)]
struct ServiceStatus {
    kind: u32,
    state: u32,
    controls: u32,
    exit_code: u32,
    specific_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, db: *const u16, access: u32) -> Raw;
    fn OpenServiceW(manager: Raw, name: *const u16, access: u32) -> Raw;
    fn QueryServiceConfigW(service: Raw, config: *mut Config, size: u32, needed: *mut u32) -> i32;
    fn QueryServiceStatus(service: Raw, status: *mut ServiceStatus) -> i32;
    fn ControlService(service: Raw, control: u32, status: *mut ServiceStatus) -> i32;
    fn DeleteService(service: Raw) -> i32;
    fn CloseServiceHandle(handle: Raw) -> i32;
}
struct Service(Raw);
impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: owned SCM handle.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn denied(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.to_owned())
}
fn validate(kind: u32, path: &str) -> io::Result<&str> {
    let bad = || denied("not a verified GoodbyeDPI WinDivert kernel driver path; refusing removal");
    if kind != SERVICE_KERNEL_DRIVER {
        return Err(bad());
    }
    let path = if let Some(x) = path.strip_prefix('"') {
        x.strip_suffix('"').ok_or_else(bad)?
    } else {
        path
    };
    let path = path
        .strip_prefix(r"\??\")
        .or_else(|| path.strip_prefix(r"\\?\"))
        .unwrap_or(path);
    let bytes = path.as_bytes();
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || &bytes[1..3] != b":\\"
        || path[3..].contains([':', '/', '"', '%'])
    {
        return Err(bad());
    }
    let lower = path[3..].to_ascii_lowercase();
    let mut parts: Vec<_> = lower.split('\\').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || p.ends_with(['.', ' ']))
    {
        return Err(bad());
    }
    let Some(driver) = parts.pop() else {
        return Err(bad());
    };
    if !matches!(driver, "windivert64.sys" | "windivert32.sys") {
        return Err(bad());
    }
    if matches!(
        parts.last(),
        Some(&"x86_64" | &"x86" | &"x86_32" | &"amd64" | &"x64")
    ) {
        parts.pop();
    }
    let Some(folder) = parts.pop() else {
        return Err(bad());
    };
    let versioned = folder.strip_prefix("goodbyedpi-").is_some_and(|suffix| {
        suffix.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
    });
    if folder != "goodbyedpi" && !versioned {
        return Err(bad());
    }
    Ok(path)
}

fn checked_path(
    service: &Service,
) -> io::Result<(String, crate::win32::files::Identity, std::fs::File)> {
    // QueryServiceConfigW documents an 8 KiB maximum. usize provides Config alignment.
    let mut mem = [0usize; 8192 / size_of::<usize>()];
    let p = mem.as_mut_ptr().cast::<Config>();
    let mut needed = 0;
    // SAFETY: aligned, initialized buffer of exactly 8192 bytes. Check the returned string bounds.
    if unsafe { QueryServiceConfigW(service.0, p, 8192, &mut needed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let cfg = unsafe { &*p };
    let offset = (cfg.path as usize).wrapping_sub(p as usize);
    if offset < size_of::<Config>() || offset >= 8192 || !offset.is_multiple_of(2) {
        return Err(denied("invalid SCM path pointer"));
    }
    let buffer = unsafe {
        std::slice::from_raw_parts(
            mem.as_ptr().cast::<u16>().add(offset / 2),
            (8192 - offset) / 2,
        )
    };
    let end = buffer
        .iter()
        .position(|v| *v == 0)
        .ok_or_else(|| denied("unterminated SCM path"))?;
    let raw = String::from_utf16(&buffer[..end]).map_err(|_| denied("invalid SCM path"))?;
    let path = validate(cfg.kind, &raw)?;
    let real = std::fs::canonicalize(Path::new(path))?;
    let actual = real
        .to_str()
        .ok_or_else(|| denied("invalid canonical path"))?;
    if !validate(cfg.kind, actual)?.eq_ignore_ascii_case(path) {
        return Err(denied("redirected driver path"));
    }
    let handle = crate::win32::files::pin(&real, false, false)?;
    let id = crate::win32::files::identity(&handle, false)?;
    Ok((path.to_owned(), id, handle))
}
fn process_check(success: bool, stdout: &[u8], image: &str) -> io::Result<()> {
    if !success || stdout.is_empty() {
        return Err(denied("tasklist process inspection failed"));
    }
    if String::from_utf8_lossy(stdout)
        .to_ascii_lowercase()
        .contains(image)
    {
        return Err(denied(
            "active WinDivert consumer process detected; close it first",
        ));
    }
    Ok(())
}
fn idle() -> io::Result<()> {
    for img in ["goodbyedpi.exe", "winws.exe"] {
        let out = run_sys_cmd(
            "tasklist.exe",
            &["/FI", &format!("IMAGENAME eq {img}"), "/NH", "/FO", "CSV"],
        )?;
        process_check(out.status.success(), &out.stdout, img)?;
    }
    Ok(())
}
fn scm_result(ok: i32) -> io::Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn already_removed(e: &io::Error) -> Option<&'static str> {
    match e.raw_os_error() {
        Some(1060) => Some("absent"),
        Some(1072) => Some("already marked for deletion; reboot to complete removal"),
        _ => None,
    }
}

fn stop_and_delete(
    name: &str,
    state: u32,
    mut recheck: impl FnMut() -> io::Result<()>,
    stop: impl FnOnce() -> io::Result<()>,
    delete: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if state != SERVICE_STOPPED {
        crate::safe_eprintln!(
            "{name}: driver is running or transitioning. SCM verifies the configured path only; reboot to complete unload."
        );
        if state != SERVICE_STOP_PENDING {
            recheck()?;
            if let Err(e) = stop() {
                match e.raw_os_error() {
                    Some(1062) => {} // Already stopped.
                    Some(1052 | 1061) => {
                        crate::safe_eprintln!(
                            "{name}: cannot stop now ({e}); requesting deletion on unload."
                        )
                    }
                    _ => return Err(e),
                }
            }
        }
    }
    recheck()?;
    delete()
}

fn execute<T>(
    mut inspect: impl FnMut(&str) -> io::Result<Option<T>>,
    mut processes: impl FnMut() -> io::Result<()>,
    mut remove: impl FnMut(&str, &T) -> io::Result<()>,
) -> io::Result<()> {
    processes()?;
    // Inspect both even if the first fails. An unverifiable configuration still
    // blocks all mutations, but an absent or delete-pending driver is harmless.
    let plan = NAMES.map(|name| (name, inspect(name)));
    let blocked = plan
        .iter()
        .any(|(_, s)| s.as_ref().is_err_and(|e| already_removed(e).is_none()));
    let mut failed = false;
    let report = plan
        .map(|(name, inspected)| {
            let result = match inspected {
                Ok(None) => Ok("absent"),
                Ok(Some(_)) if blocked => Ok("verified; skipped because preflight failed"),
                Ok(Some(service)) => processes()
                    .and_then(|()| remove(name, &service))
                    .map(|()| "deletion accepted; reboot to complete removal"),
                Err(e) => Err(e),
            };
            match result {
                Ok(status) => format!("{name}: {status}"),
                Err(e) => match already_removed(&e) {
                    Some(status) => format!("{name}: {status}"),
                    None => {
                        failed = true;
                        format!("{name}: failed ({e})")
                    }
                },
            }
        })
        .join("\n");
    if failed {
        return Err(io::Error::other(report));
    }
    crate::safe_println!("{report}");
    Ok(())
}
pub(super) fn cleanup() -> io::Result<()> {
    // SAFETY: NULL machine/database select the local SCM. SC_MANAGER_CONNECT.
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), 1) };
    if manager.is_null() {
        return Err(io::Error::last_os_error());
    }
    let manager = Service(manager);
    execute(
        |name| {
            let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
            // SAFETY: NUL-terminated service name. Preflight config, status, stop and delete rights.
            let raw = unsafe { OpenServiceW(manager.0, wide.as_ptr(), 0x10025) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let s = Service(raw);
            let path = checked_path(&s)?;
            Ok(Some((s, path)))
        },
        idle,
        |name, (s, (path, id, _pin))| {
            let mut status = ServiceStatus::default();
            // SAFETY: The same verified SCM handle stays open for status, stop and delete.
            scm_result(unsafe { QueryServiceStatus(s.0, &mut status) })?;
            stop_and_delete(
                name,
                status.state,
                || {
                    let (current, actual, _handle) = checked_path(s)?;
                    if current != *path || actual != *id {
                        return Err(denied("service configuration changed"));
                    }
                    Ok(())
                },
                // SAFETY: status is writable SERVICE_STATUS storage, s owns the handle.
                || scm_result(unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut status) }),
                // SAFETY: No service name is reopened between verification and deletion.
                || scm_result(unsafe { DeleteService(s.0) }),
            )
        },
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn driver_path_and_type_must_both_match() {
        let path = r"\??\C:\Araçlar\GoodbyeDPI-0.2.3rc3\x86_64\WinDivert64.sys";
        assert!(validate(1, path).is_ok());
        assert!(validate(1, r#""C:\GoodbyeDPI\x86\WinDivert32.sys""#).is_ok());
        assert!(validate(2, path).is_err());
        for p in [
            r"C:\NotGoodbyeDPI\WinDivert64.sys",
            r"C:\GoodbyeDPI\other.sys",
            r"C:\GoodbyeDPI\..\WinDivert64.sys",
            r"C:\Other\WinDivert64.sys GoodbyeDPI",
            r"C:\GoodbyeDPI\WinDivert64.sys:stream",
            r"\\server\GoodbyeDPI\WinDivert32.sys",
        ] {
            assert!(validate(1, p).is_err(), "{p}");
        }
    }
    #[test]
    fn second_driver_or_failed_process_query_blocks_all_removal() {
        let mut count = 0;
        for ok in [false, true] {
            assert!(
                execute(
                    |name| if name == NAMES[1] {
                        Err(denied("foreign"))
                    } else {
                        Ok(Some(()))
                    },
                    || process_check(ok, b"nothing", "winws.exe"),
                    |_, _| {
                        count += 1;
                        Ok(())
                    }
                )
                .is_err()
            );
        }
        assert_eq!(count, 0);
        assert!(process_check(true, b"WINWS.EXE", "winws.exe").is_err());
        assert!(process_check(true, b"goodbyedpi.exe", "goodbyedpi.exe").is_err());
    }

    #[test]
    fn missing_or_delete_pending_service_does_not_skip_the_other_driver() {
        for code in [1060, 1072] {
            for during_delete in [false, true] {
                let mut inspected = Vec::new();
                let mut changed = Vec::new();
                execute(
                    |name| {
                        inspected.push(name.to_owned());
                        if !during_delete && name == NAMES[0] {
                            Err(io::Error::from_raw_os_error(code))
                        } else {
                            Ok(Some(()))
                        }
                    },
                    || Ok(()),
                    |name, _| {
                        changed.push(name.to_owned());
                        if name == NAMES[0] {
                            Err(io::Error::from_raw_os_error(code))
                        } else {
                            Ok(())
                        }
                    },
                )
                .unwrap();
                assert_eq!(inspected, NAMES);
                assert_eq!(changed, &NAMES[usize::from(!during_delete)..]);
            }
        }
    }

    #[test]
    fn both_results_survive_preflight_or_removal_failure() {
        for preflight in [true, false] {
            let mut inspected = 0;
            let mut changed = 0;
            let err = execute(
                |name| {
                    inspected += 1;
                    if preflight && name == NAMES[0] {
                        Err(io::Error::from_raw_os_error(5))
                    } else {
                        Ok(Some(()))
                    }
                },
                || Ok(()),
                |name, _| {
                    changed += 1;
                    if name == NAMES[0] {
                        Err(io::Error::from_raw_os_error(5))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err()
            .to_string();
            assert_eq!(inspected, 2);
            assert_eq!(changed, if preflight { 0 } else { 2 });
            assert!(err.contains("WinDivert: failed") && err.contains("WinDivert14:"));
            assert!(err.contains(if preflight {
                "skipped"
            } else {
                "deletion accepted"
            }));
        }
        assert!(already_removed(&io::Error::from_raw_os_error(1062)).is_none());
    }

    #[test]
    fn running_drivers_recheck_before_stop_and_delete() {
        for code in [1062, 1052, 1061, 5] {
            let mut checks = 0;
            let mut deleted = false;
            let result = stop_and_delete(
                NAMES[0],
                4,
                || {
                    checks += 1;
                    Ok(())
                },
                || Err(io::Error::from_raw_os_error(code)),
                || {
                    deleted = true;
                    Ok(())
                },
            );
            assert_eq!(deleted, code != 5);
            assert_eq!(checks, if deleted { 2 } else { 1 });
            assert_eq!(result.is_ok(), deleted);
        }
        for state in [SERVICE_STOPPED, SERVICE_STOP_PENDING] {
            stop_and_delete(NAMES[0], state, || Ok(()), || panic!("stop"), || Ok(())).unwrap();
        }
        assert!(
            stop_and_delete(
                NAMES[0],
                4,
                || Err(denied("changed")),
                || panic!("stop"),
                || panic!("delete")
            )
            .is_err()
        );
    }
}
