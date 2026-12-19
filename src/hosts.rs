//! Safe, in-place Windows hosts file manager for DiscordLane.
//! Preserves original NTFS ACLs, owner, BOM, and surrounding bytes bit-for-bit,
//! never uses MoveFileEx/rename on hosts, and supports clean one-command rollback.

use crate::config::DomainPolicy;
use crate::win32::{flush_dns_cache, is_elevated, system32_dir};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub const BEGIN_MARKER: &str = "# BEGIN discordlane";
pub const END_MARKER: &str = "# END discordlane";
const MAX_HOSTS_BYTES: u64 = 32 * 1024 * 1024;
const LOCK_RETRY_WINDOW: Duration = Duration::from_secs(5);

/// Locate the system hosts path via GetSystemDirectoryW and verify DataBasePath is standard.
pub fn system_hosts_path() -> io::Result<PathBuf> {
    let sys32 = system32_dir()?;
    let expected = sys32.join(r"drivers\etc\hosts");

    #[cfg(windows)]
    {
        verify_default_database_path(&sys32)?;
    }

    Ok(expected)
}

#[cfg(windows)]
fn verify_default_database_path(sys32: &Path) -> io::Result<()> {
    use std::ffi::c_void;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            key: *mut c_void,
            subkey: *const u16,
            value: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut c_void,
            bytes: *mut u32,
        ) -> i32;
    }
    // Win32 predefined HKEYs are sign-extended LONG values on Win64.
    const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002u32 as i32 as isize as *mut c_void;
    const STRING_NO_EXPAND: u32 = 0x1000_0006; // RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND
    let subkey: Vec<_> = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
        .encode_utf16()
        .chain([0])
        .collect();
    let value: Vec<_> = "DataBasePath".encode_utf16().chain([0]).collect();
    let mut buffer = vec![0u16; 32768];
    let mut bytes = size_of_val(buffer.as_slice()) as u32;
    let mut kind = 0;
    // SAFETY: Both input strings are NUL-terminated and the byte count covers
    // the writable UTF-16 buffer. Never expand variables from the process environment.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            STRING_NO_EXPAND,
            &mut kind,
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc != 0 {
        let e = io::Error::from_raw_os_error(rc);
        return Err(io::Error::new(
            e.kind(),
            format!("could not read Tcpip DataBasePath: {e}"),
        ));
    }
    validate_database_path(&registry_string(&buffer, bytes, kind)?, sys32)
}

#[cfg(windows)]
fn registry_string(buffer: &[u16], bytes: u32, kind: u32) -> io::Result<String> {
    let invalid = || {
        io::Error::new(
            ErrorKind::InvalidData,
            "invalid Tcpip DataBasePath registry string",
        )
    };
    if !matches!(kind, 1 | 2) || !bytes.is_multiple_of(2) {
        return Err(invalid());
    }
    let data = buffer
        .get(..bytes as usize / 2)
        .and_then(|units| units.strip_suffix(&[0]))
        .filter(|units| !units.contains(&0))
        .ok_or_else(invalid)?;
    String::from_utf16(data).map_err(|_| invalid())
}

#[cfg(windows)]
fn validate_database_path(value: &str, sys32: &Path) -> io::Result<()> {
    let expected_raw = r"%SystemRoot%\System32\drivers\etc";
    let expected_expanded = sys32.join(r"drivers\etc");
    if !value.eq_ignore_ascii_case(expected_raw)
        && !expected_expanded
            .to_str()
            .is_some_and(|path| value.eq_ignore_ascii_case(path))
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("non-default Tcpip DataBasePath detected ({value:?}); refusing hosts access"),
        ));
    }
    Ok(())
}

/// Format our ASCII CRLF hosts block. Never emits BOM or non-ASCII bytes.
pub fn render_block(policy: DomainPolicy, include_ipv6: bool) -> Vec<u8> {
    let mut out = String::with_capacity(1024);
    out.push_str(BEGIN_MARKER);
    out.push_str("\r\n");
    for host in policy.hosts() {
        out.push_str("127.77.0.1 ");
        out.push_str(host);
        out.push_str("\r\n");
        if include_ipv6 {
            out.push_str("::1 ");
            out.push_str(host);
            out.push_str("\r\n");
        }
    }
    out.push_str(END_MARKER);
    out.push_str("\r\n");
    out.into_bytes()
}

/// Remove any existing DiscordLane marker block, preserving surrounding bytes exactly.
/// Also removes a single synthetic CRLF separator if it immediately preceded our block and was
/// appended by `apply_hosts_block` (marked via a leading marker tag).
pub fn remove_block_bytes(original: &[u8]) -> io::Result<Vec<u8>> {
    reject_utf16(original)?;
    let (Some(start), Some(end)) = find_marker_span(original)? else {
        return Ok(original.to_vec());
    };
    let mut out = Vec::with_capacity(original.len());
    out.extend_from_slice(&original[..start]);
    out.extend_from_slice(&original[end..]);
    Ok(out)
}

/// CDX-R2-1: Remove only IPv6 loopback mappings from an existing managed block during IPv4-only
/// rollback, without recreating an absent block (`discordlane off`) or adding previously disabled domains.
/// Returns `Ok(None)` when no managed block exists or no IPv6 mappings are present.
pub fn degrade_block_to_ipv4_only_bytes(original: &[u8]) -> io::Result<Option<Vec<u8>>> {
    reject_utf16(original)?;
    let (Some(start), Some(end)) = find_marker_span(original)? else {
        return Ok(None);
    };
    let block = &original[start..end];
    let mut new_block = Vec::with_capacity(block.len());
    let mut removed_any = false;
    for chunk in block.split_inclusive(|&b| b == b'\n') {
        let mut line = chunk;
        if line.ends_with(b"\n") {
            line = &line[..line.len() - 1];
        }
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        let trimmed = trim_ascii_bytes(line);
        let is_v6 = !trimmed.starts_with(b"#")
            && trimmed
                .split(|b| b.is_ascii_whitespace())
                .find(|t| !t.is_empty())
                .and_then(|tok| std::str::from_utf8(tok).ok())
                .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
                .is_some_and(|ip| ip.is_loopback());
        if is_v6 {
            removed_any = true;
            continue;
        }
        new_block.extend_from_slice(chunk);
    }
    if !removed_any {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(original.len());
    out.extend_from_slice(&original[..start]);
    out.extend_from_slice(&new_block);
    out.extend_from_slice(&original[end..]);
    Ok(Some(out))
}

/// Insert or replace our hosts block, preserving every byte outside our block verbatim.
/// If the original file does not end with a newline, inserts `\r\n` inside the managed prefix
/// so removing the block later restores the file byte-identically.
pub fn apply_block_bytes(
    original: &[u8],
    policy: DomainPolicy,
    include_ipv6: bool,
) -> io::Result<Vec<u8>> {
    reject_utf16(original)?;
    let cleaned = remove_block_bytes(original)?;
    let block = render_block(policy, include_ipv6);
    let mut out = Vec::with_capacity(cleaned.len() + block.len() + 32);
    out.extend_from_slice(&cleaned);
    if !cleaned.is_empty() && !cleaned.ends_with(b"\n") {
        // Remove the separator only if the block remains at EOF.
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(BEGIN_MARKER.as_bytes());
        out.extend_from_slice(b"\r\n# discordlane-sep-crlf\r\n");
        // Append body after BEGIN_MARKER\r\n
        let body_start = BEGIN_MARKER.len() + 2;
        out.extend_from_slice(&block[body_start..]);
    } else {
        out.extend_from_slice(&block);
    }
    Ok(out)
}

fn reject_utf16(bytes: &[u8]) -> io::Result<()> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "UTF-16 encoded hosts file is not supported; aborting to avoid corruption",
        ));
    }
    Ok(())
}

/// Locate the byte range `[start..end]` covering our block (including any synthetic leading CRLF
/// recorded by `# discordlane-sep-crlf`).
fn find_marker_span(bytes: &[u8]) -> io::Result<(Option<usize>, Option<usize>)> {
    let mut begin_start: Option<usize> = None;
    let mut begin_line_end: Option<usize> = None;
    let mut end_finish: Option<usize> = None;

    let mut pos = 0usize;
    let mut first_line = true;
    while pos < bytes.len() {
        let line_start = pos;
        let mut line_end = pos;
        while line_end < bytes.len() && bytes[line_end] != b'\n' {
            line_end += 1;
        }
        let next_pos = if line_end < bytes.len() {
            line_end + 1
        } else {
            line_end
        };
        let mut content = &bytes[line_start..line_end];
        if content.ends_with(b"\r") {
            content = &content[..content.len() - 1];
        }
        if first_line {
            first_line = false;
            if content.starts_with(&[0xef, 0xbb, 0xbf]) {
                content = &content[3..];
            }
        }
        let trimmed = trim_ascii_bytes(content);

        if trimmed == BEGIN_MARKER.as_bytes() {
            if begin_start.is_some() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "duplicate BEGIN marker in hosts file",
                ));
            }
            begin_start = Some(
                if line_start == 0 && bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
                    3
                } else {
                    line_start
                },
            );
            begin_line_end = Some(next_pos);
        } else if trimmed == END_MARKER.as_bytes() {
            if begin_start.is_none() || end_finish.is_some() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "unexpected or duplicate END marker in hosts file",
                ));
            }
            end_finish = Some(next_pos);
        }

        pos = next_pos;
    }

    match (begin_start, end_finish) {
        (None, None) => Ok((None, None)),
        (Some(mut s), Some(e)) => {
            if let Some(after_begin) = begin_line_end
                && bytes[after_begin..e].starts_with(b"# discordlane-sep-crlf\r\n")
                && e == bytes.len()
                && s >= 2
                && &bytes[s - 2..s] == b"\r\n"
            {
                s -= 2;
            }
            Ok((Some(s), Some(e)))
        }
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "unclosed DiscordLane marker block in hosts file",
        )),
    }
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn bounded_read(file: &mut File) -> io::Result<Vec<u8>> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(MAX_HOSTS_BYTES + 1).read_to_end(&mut bytes)?;
    check_size(bytes.len())?;
    Ok(bytes)
}

fn check_size(len: usize) -> io::Result<()> {
    if len as u64 > MAX_HOSTS_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "hosts would exceed the 32 MiB safety limit",
        ));
    }
    Ok(())
}

fn open_for_edit(path: &Path) -> io::Result<(File, Option<ReadOnlyGuard>)> {
    #[cfg(windows)]
    use std::os::windows::fs::OpenOptionsExt;
    let deadline = Instant::now() + LOCK_RETRY_WINDOW;
    loop {
        let result = (|| {
            // For read-only hosts, keep the name pinned during the attribute change.
            let restore = if fs::symlink_metadata(path)?.permissions().readonly() {
                let mut opts = OpenOptions::new();
                #[cfg(windows)]
                opts.access_mode(0x180)
                    .share_mode(3)
                    .custom_flags(crate::win32::files::NO_FOLLOW);
                #[cfg(not(windows))]
                opts.read(true);
                let attrs = opts.open(path)?;
                #[cfg(windows)]
                crate::win32::files::identity(&attrs, false)?;
                let perms = attrs.metadata()?.permissions();
                let mut writable = perms.clone();
                #[allow(clippy::permissions_set_readonly_false)]
                writable.set_readonly(false);
                attrs.set_permissions(writable)?;
                Some(ReadOnlyGuard(attrs, perms))
            } else {
                None
            };
            let mut opts = OpenOptions::new();
            opts.read(true).write(true);
            #[cfg(windows)]
            opts.share_mode(crate::win32::files::SHARE_READ)
                .custom_flags(crate::win32::files::NO_FOLLOW);
            let file = opts.open(path)?;
            #[cfg(windows)]
            {
                let id = crate::win32::files::identity(&file, false)?;
                if let Some(g) = &restore
                    && id != crate::win32::files::identity(&g.0, false)?
                {
                    return Err(io::Error::other("hosts identity changed"));
                }
            }
            Ok((file, restore))
        })();
        match result {
            Err(e) if matches!(e.raw_os_error(), Some(32 | 33)) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(100))
            }
            x => return x,
        }
    }
}
struct ReadOnlyGuard(File, fs::Permissions);
impl Drop for ReadOnlyGuard {
    fn drop(&mut self) {
        if let Err(e) = self.0.set_permissions(self.1.clone()) {
            crate::safe_eprintln!("Warning: failed to restore hosts read-only attribute: {e}");
        }
    }
}

fn snapshot(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(crate::win32::files::SHARE_READ);
    }
    let mut f = opts.read(true).write(true).create_new(true).open(path)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        if bounded_read(&mut f)? != bytes {
            return Err(io::Error::other("backup verification failed"));
        }
        Ok(())
    })();
    drop(f);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Step {
    Write,
    Resize,
    Sync,
    Verify,
}
fn overwrite(
    file: &mut File,
    bytes: &[u8],
    check: &mut impl FnMut(Step) -> io::Result<()>,
) -> io::Result<()> {
    file.rewind()?;
    // Write over the prefix first. Never empty the file before writing its replacement.
    let split = bytes.len() / 2;
    file.write_all(&bytes[..split])?;
    check(Step::Write)?;
    file.write_all(&bytes[split..])?;
    check(Step::Resize)?;
    file.set_len(bytes.len() as u64)?;
    check(Step::Sync)?;
    file.sync_all()?;
    check(Step::Verify)?;
    if bounded_read(file)? != bytes {
        return Err(io::Error::other("hosts verification mismatch"));
    }
    Ok(())
}

/// The caller holds the lifecycle mutex. All content I/O uses the same FILE_SHARE_READ handle.
fn edit(
    path: &Path,
    backup: bool,
    transform: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
    mut check: impl FnMut(Step) -> io::Result<()>,
) -> io::Result<()> {
    let (mut file, _restore) = open_for_edit(path)?;
    let recovery = path.with_file_name("hosts.discordlane.recovery");
    if recovery.try_exists()? {
        return Err(io::Error::other(format!(
            "interrupted hosts edit: review {} before retrying",
            recovery.display()
        )));
    }
    let before = bounded_read(&mut file)?;
    let after = transform(&before)?;
    check_size(after.len())?;
    if before == after {
        return Ok(());
    }
    if backup {
        let bak = path.with_file_name("hosts.discordlane.bak");
        match fs::symlink_metadata(&bak) {
            Err(e) if e.kind() == ErrorKind::NotFound => snapshot(&bak, &before)?,
            Err(e) => return Err(e),
            Ok(_) => {
                #[cfg(windows)]
                crate::win32::files::pin(&bak, false, false)?;
            }
        }
    }
    snapshot(&recovery, &before)?;
    let result = match overwrite(&mut file, &after, &mut check) {
        Ok(()) => Ok(()),
        Err(e) => match overwrite(&mut file, &before, &mut |_| Ok(())) {
            Ok(()) => Err(io::Error::other(format!(
                "hosts edit failed ({e}); previous contents restored and verified"
            ))),
            Err(rb) => {
                return Err(io::Error::other(format!(
                    "hosts edit failed ({e}); rollback failed ({rb}); recover manually from {}",
                    recovery.display()
                )));
            }
        },
    };
    if let Err(e) = fs::remove_file(&recovery) {
        crate::safe_eprintln!(
            "Warning: review remaining recovery snapshot {}: {e}",
            recovery.display()
        );
    }
    result
}

fn flush_after_edit(result: io::Result<()>) -> &'static str {
    if let Err(e) = result {
        crate::safe_eprintln!("Warning: hosts saved but DNS cache flush failed: {e}");
        "DNS cache flush failed"
    } else {
        "DNS cache flushed"
    }
}

#[cfg(windows)]
pub(crate) fn reconcile_ipv4_only_locked(
    _guard: &crate::win32::files::Operation,
) -> io::Result<()> {
    let path = system_hosts_path()?;
    let mut changed = false;
    edit(
        &path,
        false,
        |bytes| match degrade_block_to_ipv4_only_bytes(bytes)? {
            Some(after) => {
                changed = true;
                Ok(after)
            }
            None => Ok(bytes.to_vec()),
        },
        |_| Ok(()),
    )?;
    if changed {
        let flush = flush_after_edit(flush_dns_cache());
        crate::safe_println!("hosts IPv6 mappings removed during rollback; {flush}");
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn update_locked(
    policy: Option<(DomainPolicy, bool)>,
    _guard: &crate::win32::files::Operation,
) -> io::Result<()> {
    let path = system_hosts_path()?;
    edit(
        &path,
        policy.is_some(),
        |bytes| match policy {
            Some((p, v6)) => apply_block_bytes(bytes, p, v6),
            None => remove_block_bytes(bytes),
        },
        |_| Ok(()),
    )?;
    let flush = flush_after_edit(flush_dns_cache());
    match policy {
        Some((p, v6)) => crate::safe_println!(
            "hosts updated ({} names, IPv6={v6}); {flush}",
            p.hosts().count()
        ),
        None => crate::safe_println!("hosts block removed; {flush}"),
    }
    Ok(())
}
#[cfg(windows)]
pub fn enable_hosts(policy: DomainPolicy, include_ipv6: bool) -> io::Result<()> {
    if !is_elevated() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "discordlane on requires Administrator",
        ));
    }
    let guard = crate::win32::files::operation()?;
    crate::windows_service::verify_for_on(include_ipv6, policy)?;
    update_locked(Some((policy, include_ipv6)), &guard)
}
#[cfg(windows)]
pub fn disable_hosts() -> io::Result<()> {
    if !is_elevated() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "discordlane off requires Administrator",
        ));
    }
    let guard = crate::win32::files::operation()?;
    update_locked(None, &guard)
}
#[cfg(not(windows))]
pub fn enable_hosts(_: DomainPolicy, _: bool) -> io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}
#[cfg(not(windows))]
pub fn disable_hosts() -> io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn database_path_checks_the_entire_value_including_spaces() {
        let sys32 = Path::new(r"C:\Windows Test\System32");
        for value in [
            r"%systemroot%\SYSTEM32\drivers\etc",
            r"C:\Windows Test\system32\DRIVERS\etc",
        ] {
            validate_database_path(value, sys32).unwrap();
        }
        for bad in [
            r"evil %SystemRoot%\System32\drivers\etc",
            r"evil C:\Windows Test\System32\drivers\etc",
            r"%SystemRoot%\System32\drivers\etc other",
            r"C:\Windows\System32\drivers\etc",
            "%SystemRoot%\\System32\\drivers\\etc\0other",
            "",
        ] {
            assert_eq!(
                validate_database_path(bad, sys32).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn ipv4_only_degradation_preserves_off_and_narrower_policies() {
        // Absent managed block (discordlane off) must NEVER be recreated.
        let plain = b"127.0.0.1 localhost\r\n";
        assert_eq!(degrade_block_to_ipv4_only_bytes(plain).unwrap(), None);

        // Standard (non-beta) IPv6 block degrades to standard IPv4-only without adding beta hosts.
        let std_policy = DomainPolicy::default();
        let std_v6 = apply_block_bytes(plain, std_policy, true).unwrap();
        let degraded = degrade_block_to_ipv4_only_bytes(&std_v6).unwrap().unwrap();
        let text = std::str::from_utf8(&degraded).unwrap();
        assert!(!text.contains("::1"), "{text}");
        assert!(text.contains("127.77.0.1 discord.com"));
        assert!(!text.contains("ptb.discord.com"));
        assert!(!text.contains("canary.discord.com"));
        // Second call is a no-op once IPv6 entries are already absent.
        assert_eq!(degrade_block_to_ipv4_only_bytes(&degraded).unwrap(), None);

        // Beta IPv6 block degrades to beta IPv4-only while preserving beta IPv4 entries.
        let beta_policy = DomainPolicy { include_beta: true };
        let beta_v6 = apply_block_bytes(plain, beta_policy, true).unwrap();
        let degraded_beta = degrade_block_to_ipv4_only_bytes(&beta_v6).unwrap().unwrap();
        let beta_text = std::str::from_utf8(&degraded_beta).unwrap();
        assert!(!beta_text.contains("::1"), "{beta_text}");
        assert!(beta_text.contains("127.77.0.1 ptb.discord.com"));
        assert!(beta_text.contains("127.77.0.1 canary.discord.com"));
        assert_eq!(remove_block_bytes(&degraded_beta).unwrap(), plain);
    }

    #[cfg(windows)]
    #[test]
    fn registry_strings_reject_invalid_type_length_terminator_and_utf16() {
        let text = [0x00fc, 0, 1];
        for kind in [1, 2] {
            assert_eq!(registry_string(&text, 4, kind).unwrap(), "ü");
        }
        for (data, size, kind) in [
            (&text[..], 4, 7),
            (&text, 0, 1),
            (&text, 3, 1),
            (&text, 8, 1),
            (&text, 2, 1),
            (&[1, 0, 2, 0], 8, 1),
            (&[1, 0, 0], 6, 2),
            (&[0xd800, 0], 4, 1),
        ] {
            assert_eq!(
                registry_string(data, size, kind).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn round_trip_byte_identical_without_trailing_newline_and_with_bom() {
        let policy = DomainPolicy::default();
        let cases: &[&[u8]] = &[
            b"",
            b"# comment without trailing newline",
            b"\xef\xbb\xbf127.0.0.1 localhost\r\n# keep me",
            b"127.0.0.1 localhost\r\n",
        ];
        for orig in cases {
            let applied = apply_block_bytes(orig, policy, false).unwrap();
            assert!(
                applied
                    .windows(BEGIN_MARKER.len())
                    .any(|w| w == BEGIN_MARKER.as_bytes())
            );
            assert!(
                applied
                    .windows(END_MARKER.len())
                    .any(|w| w == END_MARKER.as_bytes())
            );
            // Idempotent re-apply produces identical output.
            let reapplied = apply_block_bytes(&applied, policy, false).unwrap();
            assert_eq!(applied, reapplied);
            // Uninstall restores original bytes bit-for-bit!
            let restored = remove_block_bytes(&applied).unwrap();
            assert_eq!(&restored, orig);
        }
    }

    #[test]
    fn rejects_utf16_hosts() {
        let utf16_le = [0xff, 0xfe, b'#', 0x00];
        assert!(apply_block_bytes(&utf16_le, DomainPolicy::default(), false).is_err());
        assert!(remove_block_bytes(&utf16_le).is_err());
    }

    #[test]
    fn in_place_write_handles_readonly_and_backup() {
        let dir = crate::test_dir("hosts");
        let file = dir.join("hosts");
        let bak = dir.join("hosts.discordlane.bak");
        let orig = b"127.0.0.1 localhost";
        fs::write(&file, orig).unwrap();
        let mut perms = fs::metadata(&file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&file, perms).unwrap();

        let applied = apply_block_bytes(orig, DomainPolicy::default(), false).unwrap();
        edit(&file, true, |_| Ok(applied), |_| Ok(())).unwrap();
        assert!(fs::metadata(&file).unwrap().permissions().readonly());
        assert_eq!(fs::read(&bak).unwrap(), orig);

        let restored = remove_block_bytes(&fs::read(&file).unwrap()).unwrap();
        edit(&file, false, |_| Ok(restored), |_| Ok(())).unwrap();
        assert_eq!(fs::read(&file).unwrap(), orig);

        // Cleanup test directory
        let mut p = fs::metadata(&file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        fs::set_permissions(&file, p).unwrap();
        fs::remove_file(&file).unwrap();
        fs::remove_file(&bak).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn bom_on_marker_and_later_appends_preserve_lines() {
        let p = DomainPolicy::default();
        let mut a = b"\xef\xbb\xbf".to_vec();
        a.extend(render_block(p, false));
        a.extend(b"next\r\n");
        assert_eq!(remove_block_bytes(&a).unwrap(), b"\xef\xbb\xbfnext\r\n");
        let mut b = apply_block_bytes(b"first", p, false).unwrap();
        b.extend(b"next\r\n");
        assert_eq!(remove_block_bytes(&b).unwrap(), b"first\r\nnext\r\n");
    }
    #[test]
    fn failure_at_each_edit_stage_recovers_current_snapshot() {
        let dir = crate::test_dir("rollback");
        let path = dir.join("hosts");
        let original = b"latest-custom-entry";
        fs::write(&path, original).unwrap();
        fs::write(dir.join("hosts.discordlane.bak"), b"old").unwrap();
        for fail in [Step::Write, Step::Resize, Step::Sync, Step::Verify] {
            let e = edit(
                &path,
                true,
                |_| Ok(b"modified".to_vec()),
                |step| {
                    if step == fail {
                        Err(io::Error::from_raw_os_error(112))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err();
            assert!(e.to_string().contains("restored and verified"));
            assert_eq!(fs::read(&path).unwrap(), original);
            assert!(!dir.join("hosts.discordlane.recovery").exists());
        }
        fs::write(dir.join("hosts.discordlane.recovery"), b"pending").unwrap();
        assert!(edit(&path, true, |_| Ok(vec![]), |_| Ok(())).is_err());
        assert_eq!(fs::read(path).unwrap(), original);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn reject_oversized_result_and_report_flush_error() {
        assert!(check_size(MAX_HOSTS_BYTES as usize).is_ok());
        assert!(check_size(MAX_HOSTS_BYTES as usize + 1).is_err());
        assert!(flush_after_edit(Err(io::Error::other("fixture"))).contains("failed"));
    }
    #[cfg(windows)]
    #[test]
    fn exclusive_writer_covers_transform_and_verification() {
        let dir = crate::test_dir("sharing");
        let path = dir.join("hosts");
        fs::write(&path, b"one").unwrap();
        edit(
            &path,
            false,
            |orig| {
                assert_eq!(orig, b"one");
                assert!(OpenOptions::new().write(true).open(&path).is_err());
                assert!(fs::rename(&path, dir.join("moved")).is_err());
                Ok(b"two".to_vec())
            },
            |_| Ok(()),
        )
        .unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn input_and_result_limits_precede_any_file_change() {
        let dir = crate::test_dir("hosts-cap");
        let path = dir.join("hosts");
        let mut file = File::create(&path).unwrap();
        file.set_len(MAX_HOSTS_BYTES + 1).unwrap();
        drop(file);
        assert!(
            edit(
                &path,
                true,
                |_| panic!("oversized hosts must never reach transform"),
                |_| Ok(())
            )
            .is_err()
        );
        file = File::create(&path).unwrap();
        file.write_all(b"original").unwrap();
        drop(file);
        assert!(
            edit(
                &path,
                true,
                |_| Ok(vec![0; MAX_HOSTS_BYTES as usize + 1]),
                |_| Ok(())
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"original");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
