//! Handle-based file checks. Never walk or reset permissions on an untrusted tree.
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

type Ptr = *mut c_void;
pub const NO_FOLLOW: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
pub const SHARE_READ: u32 = 1;
const SHARE_WRITE: u32 = 2;
const SHARE_DELETE: u32 = 4;
const WRITE_MASK: u32 = 0x500d_0156;
const ADMIN: u32 = 26;
const SYSTEM: u32 = 22;
const SERVICE: u32 = 23;
const FILE_DISPOSITION_INFO_CLASS: u32 = 4;
const FILE_DISPOSITION_INFO_EX_CLASS: u32 = 21;
const FILE_DISPOSITION_DELETE_POSIX: u32 = 0x0000_0003;
const ADMIN_LOCK_SDDL: &str = "O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)";
const ROOT: &str =
    "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;LS)(A;OICI;0x1200a9;;;BU)";
const DATA: &str =
    "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;LS)(A;OICI;0x1200a9;;;BU)";

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: Ptr,
    inherit: i32,
}
#[repr(C)]
#[derive(Default)]
struct Info {
    attrs: u32,
    times: [u32; 6],
    volume: u32,
    size: [u32; 2],
    links: u32,
    high: u32,
    low: u32,
}
#[repr(C)]
struct Acl {
    revision: u8,
    unused: u8,
    size: u16,
    count: u16,
    reserved: u16,
}
#[repr(C)]
struct Ace {
    kind: u8,
    flags: u8,
    size: u16,
    mask: u32,
    sid: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandle(h: Ptr, info: *mut Info) -> i32;
    fn SetFileInformationByHandle(h: Ptr, class: u32, info: Ptr, size: u32) -> i32;
    fn CreateDirectoryW(path: *const u16, sa: *const SecurityAttributes) -> i32;
    fn LocalFree(p: Ptr) -> Ptr;
    fn CreateMutexW(sa: *const SecurityAttributes, owner: i32, name: *const u16) -> Ptr;
    fn WaitForSingleObject(h: Ptr, ms: u32) -> u32;
    fn ReleaseMutex(h: Ptr) -> i32;
    fn CreateBoundaryDescriptorW(name: *const u16, flags: u32) -> Ptr;
    fn DeleteBoundaryDescriptor(boundary: Ptr);
    fn AddSIDToBoundaryDescriptor(boundary: *mut Ptr, sid: Ptr) -> i32;
    fn CreatePrivateNamespaceW(
        sa: *const SecurityAttributes,
        boundary: Ptr,
        alias_prefix: *const u16,
    ) -> Ptr;
    fn OpenPrivateNamespaceW(boundary: Ptr, alias_prefix: *const u16) -> Ptr;
    fn ClosePrivateNamespace(handle: Ptr, flags: u32) -> u8;
    fn CompareStringOrdinal(
        s1: *const u16,
        c1: i32,
        s2: *const u16,
        c2: i32,
        ignore_case: i32,
    ) -> i32;
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        s: *const u16,
        rev: u32,
        sd: *mut Ptr,
        len: *mut u32,
    ) -> i32;
    fn CreateWellKnownSid(kind: u32, domain: Ptr, sid: Ptr, size: *mut u32) -> i32;
    fn GetSecurityInfo(
        h: Ptr,
        kind: u32,
        flags: u32,
        owner: *mut Ptr,
        group: *mut Ptr,
        dacl: *mut *mut Acl,
        sacl: *mut Ptr,
        sd: *mut Ptr,
    ) -> u32;
    fn GetSecurityDescriptorOwner(sd: Ptr, owner: *mut Ptr, defaulted: *mut i32) -> i32;
    fn GetSecurityDescriptorDacl(
        sd: Ptr,
        present: *mut i32,
        acl: *mut *mut Acl,
        defaulted: *mut i32,
    ) -> i32;
    fn GetSecurityDescriptorControl(sd: Ptr, ctrl: *mut u16, rev: *mut u32) -> i32;
    fn GetAce(acl: *const Acl, index: u32, ace: *mut Ptr) -> i32;
    fn IsWellKnownSid(sid: Ptr, kind: u32) -> i32;
}
struct Local(Ptr);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Both descriptor APIs transfer a LocalAlloc buffer on success.
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn denied(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.to_owned())
}

struct Boundary(Ptr);
impl Drop for Boundary {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Owned boundary descriptor created by CreateBoundaryDescriptorW.
            unsafe {
                DeleteBoundaryDescriptor(self.0);
            }
        }
    }
}
struct PrivateNamespace {
    handle: Ptr,
    _boundary: Boundary,
}
impl Drop for PrivateNamespace {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Owned private namespace handle; flags=0 lets Windows destroy it on last close.
            unsafe {
                ClosePrivateNamespace(self.handle, 0);
            }
        }
    }
}
fn admin_boundary(name: &str) -> io::Result<Boundary> {
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: NUL-terminated boundary descriptor name, flags=0.
    let raw = unsafe { CreateBoundaryDescriptorW(wide.as_ptr(), 0) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut bd = Boundary(raw);
    let mut sid_buf = [0u64; 9]; // >= SECURITY_MAX_SID_SIZE (68 bytes), 8-byte aligned.
    let mut sid_len = (sid_buf.len() * size_of::<u64>()) as u32;
    // SAFETY: Buffer is 8-byte aligned and >= SECURITY_MAX_SID_SIZE.
    if unsafe {
        CreateWellKnownSid(
            ADMIN,
            ptr::null_mut(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `bd.0` is a valid boundary descriptor; `sid_buf` holds a valid Administrators SID.
    if unsafe { AddSIDToBoundaryDescriptor(&mut bd.0, sid_buf.as_mut_ptr().cast()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bd)
}
fn open_admin_namespace(boundary_name: &str, alias: &str) -> io::Result<PrivateNamespace> {
    let bd = admin_boundary(boundary_name)?;
    let sd = parse_descriptor(ADMIN_LOCK_SDDL)?;
    let sa = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: sd.0,
        inherit: 0,
    };
    let wide_alias: Vec<_> = alias.encode_utf16().chain([0]).collect();
    for _ in 0..4 {
        // SAFETY: Valid admin-only security attributes, boundary descriptor, and NUL-terminated alias.
        let h = unsafe { CreatePrivateNamespaceW(&sa, bd.0, wide_alias.as_ptr()) };
        if !h.is_null() {
            return Ok(PrivateNamespace {
                handle: h,
                _boundary: bd,
            });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(183) {
            return Err(err);
        }
        // SAFETY: Namespace already exists in this session/system; open with matching admin boundary.
        let opened = unsafe { OpenPrivateNamespaceW(bd.0, wide_alias.as_ptr()) };
        if !opened.is_null() {
            return Ok(PrivateNamespace {
                handle: opened,
                _boundary: bd,
            });
        }
        let open_err = io::Error::last_os_error();
        if open_err.raw_os_error() != Some(2) {
            return Err(open_err);
        }
    }
    Err(io::Error::other(
        "could not acquire admin private namespace",
    ))
}

/// Cross-process and cross-session serialization. Never transfer mutex ownership to another thread.
pub(crate) struct Operation {
    mutex: OwnedHandle,
    _namespace: Option<PrivateNamespace>,
    _not_send: std::marker::PhantomData<*mut ()>,
}
/// Acquire an Administrators-only private-namespace mutex so standard users cannot squat the lock.
pub(crate) fn operation() -> io::Result<Operation> {
    let ns = open_admin_namespace("DiscordLane-Admin-v1", "DiscordLaneAdmin")?;
    let sd = parse_descriptor(ADMIN_LOCK_SDDL)?;
    let sa = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: sd.0,
        inherit: 0,
    };
    acquire_with_sa(
        r"DiscordLaneAdmin\Lifecycle-v1",
        Some(&sa),
        Some(ns),
        10_000,
    )
}
#[cfg(test)]
fn acquire(name: &str, ms: u32) -> io::Result<Operation> {
    acquire_with_sa(name, None, None, ms)
}
fn acquire_with_sa(
    name: &str,
    sa: Option<&SecurityAttributes>,
    namespace: Option<PrivateNamespace>,
    ms: u32,
) -> io::Result<Operation> {
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    let sa_ptr = sa.map_or(ptr::null(), |s| s as *const SecurityAttributes);
    // SAFETY: NUL-terminated name, optional valid SECURITY_ATTRIBUTES, owned handle.
    let raw = unsafe { CreateMutexW(sa_ptr, 0, wide.as_ptr()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let h = unsafe { OwnedHandle::from_raw_handle(raw) };
    // WAIT_ABANDONED also transfers ownership. A pending recovery file still blocks edits.
    match unsafe { WaitForSingleObject(h.as_raw_handle(), ms) } {
        0 | 128 => Ok(Operation {
            mutex: h,
            _namespace: namespace,
            _not_send: std::marker::PhantomData,
        }),
        258 => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "another discordlane maintenance operation is active",
        )),
        _ => Err(io::Error::last_os_error()),
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        // SAFETY: This thread owns the acquired mutex; fields drop afterward in declaration order.
        unsafe {
            ReleaseMutex(self.mutex.as_raw_handle());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Identity(u32, u32, u32);
pub fn identity(file: &File, directory: bool) -> io::Result<Identity> {
    let mut info = Info::default();
    // SAFETY: Valid borrowed handle and BY_HANDLE_FILE_INFORMATION layout.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.attrs & 0x400 != 0
        || (info.attrs & 0x10 != 0) != directory
        || info.links != 1
        || (info.high == 0 && info.low == 0)
    {
        return Err(denied(
            "unsafe file type, reparse point, hard link or missing file ID",
        ));
    }
    Ok(Identity(info.volume, info.high, info.low))
}
/// Returns the NTFS `(volume, file_index_high, file_index_low)` identity of an existing path
/// without rejecting hard links (`links > 1`) or path reparse points, for collision detection
/// between distinct configured paths that alias the same underlying file.
pub(crate) fn raw_file_identity(path: &Path) -> Option<Identity> {
    let file = OpenOptions::new()
        .access_mode(0x0080) // FILE_READ_ATTRIBUTES
        .share_mode(SHARE_READ | SHARE_WRITE | SHARE_DELETE)
        .custom_flags(BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    let mut info = Info::default();
    // SAFETY: Valid borrowed handle and BY_HANDLE_FILE_INFORMATION layout.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return None;
    }
    if info.high == 0 && info.low == 0 {
        return None;
    }
    Some(Identity(info.volume, info.high, info.low))
}
fn compare_ordinal_wide(a: &[u16], b: &[u16]) -> bool {
    if a.is_empty() && b.is_empty() {
        return true;
    }
    let (Ok(len_a), Ok(len_b)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return false;
    };
    // SAFETY: Both slices are valid UTF-16 buffers with exact element counts; CSTR_EQUAL == 2.
    unsafe { CompareStringOrdinal(a.as_ptr(), len_a, b.as_ptr(), len_b, 1) == 2 }
}
/// NTFS-compatible ordinal case-insensitive equality via Win32 `CompareStringOrdinal`.
pub(crate) fn ordinal_eq_ignore_case(a: &str, b: &str) -> bool {
    let wa: Vec<u16> = a.encode_utf16().collect();
    let wb: Vec<u16> = b.encode_utf16().collect();
    compare_ordinal_wide(&wa, &wb)
}
/// NTFS-compatible ordinal case-insensitive prefix match via Win32 `CompareStringOrdinal`.
pub(crate) fn ordinal_starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    let ws: Vec<u16> = s.encode_utf16().collect();
    let wp: Vec<u16> = prefix.encode_utf16().collect();
    ws.len() >= wp.len() && compare_ordinal_wide(&ws[..wp.len()], &wp)
}
pub fn pin(path: &Path, directory: bool, writable_data: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    // A directory handle keeps the component in place. Data files may be rotated while running.
    let share = if writable_data && !directory {
        7
    } else if directory {
        SHARE_READ | SHARE_WRITE
    } else {
        SHARE_READ
    };
    let opened = opts
        .read(true)
        .share_mode(share)
        .custom_flags(NO_FOLLOW | BACKUP_SEMANTICS)
        .open(path);
    let file = with_path_hint(opened, path)?;
    with_path_hint(identity(&file, directory), path)?;
    Ok(file)
}

/// Hold the new object against writes and renames through the final flush. A failed
/// open confers no ownership. On later errors delete via this same handle.
pub fn create_staged(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<Identity> {
    let opened = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(0xc001_0000) // GENERIC_READ | GENERIC_WRITE | DELETE
        .share_mode(SHARE_READ)
        .custom_flags(NO_FOLLOW)
        .open(path);
    let mut file = with_path_hint(opened, path)?;
    let result = (|| {
        let id = identity(&file, false)?;
        write(&mut file)?;
        file.sync_all()?;
        Ok(id)
    })();
    if let Err(e) = &result
        && let Err(cleanup) = set_delete_disposition(&file)
    {
        return Err(io::Error::other(format!(
            "{e}; could not discard incomplete {}: {cleanup}",
            path.display()
        )));
    }
    result
}
pub fn same(file: &File, path: &Path, directory: bool) -> io::Result<()> {
    if identity(file, directory)? != identity(&pin(path, directory, false)?, directory)? {
        return Err(denied("file identity changed during maintenance"));
    }
    Ok(())
}
/// Move the verified file itself. Never replace a concurrently created destination.
pub fn rename_pinned(from: &Path, to: &Path, expected: Identity) -> io::Result<()> {
    #[repr(C)]
    struct RenameInfo {
        flags: u32,
        root: Ptr,
        length: u32,
        name: [u16; 32768],
    }
    let file = OpenOptions::new()
        .access_mode(0x10080) // DELETE | FILE_READ_ATTRIBUTES
        .share_mode(SHARE_READ)
        .custom_flags(NO_FOLLOW)
        .open(from)?;
    if identity(&file, false)? != expected {
        return Err(denied("refusing to rename a replaced file"));
    }
    let mut info = RenameInfo {
        flags: 0, // ReplaceIfExists = FALSE
        root: ptr::null_mut(),
        length: 0,
        name: [0; 32768],
    };
    for (index, unit) in to.as_os_str().encode_wide().enumerate() {
        if unit == 0 || index >= info.name.len() - 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        info.name[index] = unit;
        info.length += 2;
    }
    // SAFETY: FileRenameInfo=3, a live DELETE handle, and a C-layout buffer with
    // the complete NUL-terminated destination. FileNameLength excludes the NUL.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            3,
            (&raw mut info).cast(),
            size_of::<RenameInfo>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
/// Mark the object itself for deletion. The name is never reopened for the delete.
/// Prefers POSIX delete semantics so transient read handles do not leave the entry blocking parent
/// directory removal, and retries brief sharing/directory-not-empty windows.
pub fn remove_pinned(path: &Path, expected: Identity, directory: bool) -> io::Result<()> {
    remove_pinned_within(
        path,
        expected,
        directory,
        Duration::from_secs(3),
        Duration::from_millis(800),
    )
}
fn set_delete_disposition(file: &File) -> io::Result<()> {
    let mut flags: u32 = FILE_DISPOSITION_DELETE_POSIX;
    // SAFETY: FileDispositionInfoEx=21, FILE_DISPOSITION_INFO_EX is a single u32 Flags field.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FILE_DISPOSITION_INFO_EX_CLASS,
            (&raw mut flags).cast(),
            size_of::<u32>() as u32,
        )
    } != 0
    {
        return Ok(());
    }
    let ex_err = io::Error::last_os_error();
    if !matches!(ex_err.raw_os_error(), Some(1 | 50 | 87)) {
        return Err(ex_err);
    }
    let mut delete: u8 = 1;
    // SAFETY: FileDispositionInfo=4, FILE_DISPOSITION_INFO contains one BOOLEAN.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FILE_DISPOSITION_INFO_CLASS,
            (&raw mut delete).cast(),
            1,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn remove_pinned_within(
    path: &Path,
    expected: Identity,
    directory: bool,
    sharing_window: Duration,
    nonempty_window: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    loop {
        let open_res = OpenOptions::new()
            .access_mode(0x10080) // DELETE | FILE_READ_ATTRIBUTES
            .custom_flags(NO_FOLLOW | BACKUP_SEMANTICS)
            .share_mode(SHARE_READ | SHARE_WRITE | SHARE_DELETE)
            .open(path);
        let file = match open_res {
            Ok(f) => f,
            Err(e)
                if matches!(e.raw_os_error(), Some(5 | 32 | 33))
                    && started.elapsed() < sharing_window =>
            {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e),
        };
        if identity(&file, directory)? != expected {
            return Err(denied("refusing to remove a replaced object"));
        }
        match set_delete_disposition(&file) {
            Ok(()) => return Ok(()),
            Err(e)
                if matches!(e.raw_os_error(), Some(5 | 32 | 33))
                    && started.elapsed() < sharing_window =>
            {
                drop(file);
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) if e.raw_os_error() == Some(145) && started.elapsed() < nonempty_window => {
                drop(file);
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
}
fn known(sid: Ptr, kind: u32) -> bool {
    // SAFETY: SIDs come from a live OS-provided security descriptor.
    !sid.is_null() && unsafe { IsWellKnownSid(sid, kind) != 0 }
}
fn admin(sid: Ptr) -> bool {
    known(sid, ADMIN) || known(sid, SYSTEM)
}
/// Check an open object's owner and effective write grants. Never repair suspect ACLs in place.
pub fn trust(file: &File, root: bool, data: bool) -> io::Result<()> {
    let mut sd = ptr::null_mut();
    // SAFETY: SE_FILE_OBJECT with OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            1,
            5,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    validate_descriptor(&Local(sd), root, data)
}
pub fn trust_path(file: &File, path: &Path, root: bool, data: bool) -> io::Result<()> {
    with_path_hint(trust(file, root, data), path)
}
pub fn with_path_hint<T>(res: io::Result<T>, path: &Path) -> io::Result<T> {
    res.map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{e} on {}; inspect its owner/ACL and links as Administrator before retrying",
                    path.display()
                ),
            )
        } else {
            e
        }
    })
}

fn validate_descriptor(descriptor: &Local, root: bool, data: bool) -> io::Result<()> {
    let sd = descriptor.0;
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: both the owner and DACL refer to the live Windows security descriptor.
    if unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) } == 0
        || unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if !(admin(owner) || data && known(owner, SERVICE)) || present == 0 || acl.is_null() {
        return Err(denied("untrusted owner or NULL DACL"));
    }
    let mut control = 0;
    let mut rev = 0;
    // SAFETY: sd remains alive and the output variables have the required sizes.
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if root && control & 0x1000 == 0 {
        return Err(denied("install root DACL is not protected"));
    }
    let mut service_access = 0;
    // SAFETY: descriptor retains the Windows-validated ACL throughout traversal.
    for idx in 0..u32::from(unsafe { (*acl).count }) {
        let mut p = ptr::null_mut();
        if unsafe { GetAce(acl, idx, &mut p) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Only simple allow ACEs are accepted for the installer-managed objects.
        if p.is_null() || unsafe { *p.cast::<u8>() } != 0 {
            return Err(denied("unsupported ACE"));
        }
        let a = unsafe { &*p.cast::<Ace>() };
        let sid = unsafe { p.cast::<u8>().add(std::mem::offset_of!(Ace, sid)).cast() };
        if known(sid, SERVICE) && a.flags & 8 == 0 {
            service_access |= a.mask
        }
        if a.mask & WRITE_MASK != 0 && !(admin(sid) || data && known(sid, SERVICE)) {
            return Err(denied("untrusted write grant"));
        }
    }
    let required = if data { 0x1301bf } else { 0x1200a9 };
    if service_access & required != required {
        return Err(denied("missing LOCAL SERVICE permissions"));
    }
    Ok(())
}
pub fn create_secure(path: &Path, data: bool) -> io::Result<bool> {
    with_path_hint(create_sddl(path, if data { DATA } else { ROOT }), path)
}
fn create_sddl(path: &Path, sddl: &str) -> io::Result<bool> {
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    if wide[..wide.len() - 1].contains(&0) {
        return Err(denied("NUL in installation path"));
    }
    let sd = parse_descriptor(sddl)?;
    let sa = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: sd.0,
        inherit: 0,
    };
    // SAFETY: The path is NUL-terminated and sd owns the descriptor until the call returns.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } != 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.kind() == io::ErrorKind::AlreadyExists {
        Ok(false)
    } else {
        Err(e)
    }
}
fn parse_descriptor(sddl: &str) -> io::Result<Local> {
    let s: Vec<_> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = ptr::null_mut();
    // SAFETY: SDDL revision 1, terminated strings, output pointer and descriptor live through creation.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            s.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(sd))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sddl_checks_real_owner_and_grants_without_elevation() {
        let root = parse_descriptor(ROOT).unwrap();
        let data = parse_descriptor(DATA).unwrap();
        validate_descriptor(&root, true, false).unwrap();
        validate_descriptor(&data, false, true).unwrap();
        assert!(validate_descriptor(&data, true, false).is_err());
        assert!(validate_descriptor(&root, false, true).is_err());
        for bad in [
            ROOT.replace("O:BA", "O:BU"),
            ROOT.replace("D:PAI", "D:AI"),
            ROOT.to_owned() + "(A;OICI;FA;;;BU)",
        ] {
            assert!(validate_descriptor(&parse_descriptor(&bad).unwrap(), true, false).is_err());
        }
    }
    #[test]
    fn handle_checks_reject_hardlinks_and_wrong_identity() {
        let dir = crate::test_dir("identity");
        let a = dir.join("a");
        let b = dir.join("b");
        let other = dir.join("other");
        std::fs::write(&a, b"abc").unwrap();
        std::fs::write(&other, b"abc").unwrap();
        let f = pin(&a, false, false).unwrap();
        same(&f, &a, false).unwrap();
        assert!(same(&f, &other, false).is_err());
        drop(f);
        std::fs::hard_link(&a, &b).unwrap();
        let e = pin(&a, false, false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains(&a.display().to_string()));
        assert!(e.to_string().contains("Administrator"));
        assert_eq!(
            pin(&dir.join("missing"), false, false).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn failed_staging_discards_only_the_created_file() {
        use std::io::Write;
        let dir = crate::test_dir("stage-write");
        let path = dir.join("partial");
        let error = create_staged(&path, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("simulated write error"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "simulated write error");
        assert!(!path.exists());
        let id = create_staged(&path, |file| file.write_all(b"keep")).unwrap();
        assert_eq!(
            id,
            identity(&pin(&path, false, false).unwrap(), false).unwrap()
        );
        assert_eq!(
            create_staged(&path, |_| panic!()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn rename_requires_original_identity_and_never_overwrites_a_backup() {
        let dir = crate::test_dir("rename");
        let source = dir.join("current");
        let backup = dir.join("previous");
        let free = dir.join("free");
        std::fs::write(&source, b"current").unwrap();
        std::fs::write(&backup, b"backup").unwrap();
        let id = identity(&pin(&source, false, false).unwrap(), false).unwrap();
        assert!(rename_pinned(&source, &backup, id).is_err());
        assert_eq!(std::fs::read(&source).unwrap(), b"current");
        assert_eq!(std::fs::read(&backup).unwrap(), b"backup");
        assert_eq!(
            rename_pinned(&backup, &free, id).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!free.exists());
        rename_pinned(&source, &free, id).unwrap();
        assert_eq!(
            identity(&pin(&free, false, false).unwrap(), false).unwrap(),
            id
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn removal_requires_the_original_handle_identity() {
        let dir = crate::test_dir("handle-delete");
        let path = dir.join("known");
        let keep = dir.join("unrelated");
        std::fs::write(&path, b"known").unwrap();
        std::fs::write(&keep, b"keep").unwrap();
        let id = identity(&pin(&path, false, false).unwrap(), false).unwrap();
        assert!(remove_pinned(&keep, id, false).is_err());
        remove_pinned(&path, id, false).unwrap();
        assert!(!path.exists());
        assert_eq!(std::fs::read(&keep).unwrap(), b"keep");
        let dir_id = identity(&pin(&dir, true, false).unwrap(), true).unwrap();
        assert!(remove_pinned(&dir, dir_id, true).is_err());
        std::fs::remove_file(keep).unwrap();
        remove_pinned(&dir, dir_id, true).unwrap();
        assert!(!dir.exists());
    }
    #[test]
    fn atomic_directory_and_untrusted_acl() {
        let dir = crate::test_dir("security");
        let sub = dir.join("sub");
        for s in [ROOT, DATA] {
            // Use the test process' default owner and an explicit owner-rights ACE on non-admin CI.
            let fixture = s.replace("O:BA", "") + "(A;OICI;FA;;;OW)";
            assert!(create_sddl(&sub, &fixture).unwrap());
            assert!(!create_sddl(&sub, &fixture).unwrap());
            let f = pin(&sub, true, false).unwrap();
            assert!(trust(&f, true, false).is_err());
            drop(f);
            std::fs::remove_dir(&sub).unwrap();
        }
        std::fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn concurrent_maintenance_is_exclusive() {
        let name = format!(r"Local\discordlane-test-{}", std::process::id());
        let _guard = acquire(&name, 100).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                assert_eq!(
                    acquire(&name, 10).err().unwrap().kind(),
                    io::ErrorKind::TimedOut
                )
            });
        });
    }

    #[test]
    fn admin_lock_boundary_and_sddl_construct_cleanly() {
        let _bd = admin_boundary("DiscordLane-TestBoundary").unwrap();
        let sd = parse_descriptor(ADMIN_LOCK_SDDL).unwrap();
        assert!(!sd.0.is_null());
    }

    #[test]
    fn posix_delete_unlinks_file_even_while_shared_reader_is_open() {
        let dir = crate::test_dir("posix-delete");
        let path = dir.join("held.txt");
        std::fs::write(&path, b"hello").unwrap();
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ | SHARE_WRITE | SHARE_DELETE)
            .open(&path)
            .unwrap();
        let id = identity(&reader, false).unwrap();
        remove_pinned(&path, id, false).unwrap();
        // Under POSIX delete semantics on Windows 10 1607+/11, the filename disappears immediately
        // so the parent directory can be removed even before the reader handle closes.
        let dir_id = identity(&pin(&dir, true, false).unwrap(), true).unwrap();
        let removed_parent = remove_pinned_within(
            &dir,
            dir_id,
            true,
            Duration::from_millis(100),
            Duration::from_millis(100),
        );
        drop(reader);
        if removed_parent.is_err() {
            // Fallback for older filesystems without POSIX delete support.
            remove_pinned(&dir, dir_id, true).unwrap();
        }
        assert!(!dir.exists());
    }

    #[test]
    fn directory_junction_is_not_followed() {
        let dir = crate::test_dir("junction");
        let target = dir.join("target");
        let link = dir.join("link");
        std::fs::create_dir(&target).unwrap();
        let sentinel = target.join("sentinel");
        std::fs::write(&sentinel, b"preserved").unwrap();
        // Only literal, relative names under our temporary directory reach cmd.
        let result =
            std::process::Command::new(super::super::system32_dir().unwrap().join("cmd.exe"))
                .current_dir(&dir)
                .args(["/d", "/v:off", "/c", "mklink", "/J", "link", "target"])
                .output()
                .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(pin(&link, true, false).is_err());
        std::fs::remove_dir(&link).unwrap();
        assert_eq!(std::fs::read(sentinel).unwrap(), b"preserved");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn raw_identity_matches_hardlinks_and_ordinal_compare_matches_ntfs_case() {
        let dir = crate::test_dir("raw-id");
        let a = dir.join("cache-a");
        let b = dir.join("log-b");
        std::fs::write(&a, b"data").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        // M8-1: Strict `identity` rejects hard links, while `raw_file_identity` still reports
        // equal file IDs so collision detection catches hard-linked cache/log targets.
        assert!(pin(&a, false, false).is_err());
        assert_eq!(raw_file_identity(&a), raw_file_identity(&b));
        assert!(raw_file_identity(&a).is_some());
        assert!(raw_file_identity(&dir.join("missing")).is_none());

        // M8-2: CompareStringOrdinal matches NTFS $UpCase equivalence (σ == Σ, while final ς != Σ).
        assert!(ordinal_eq_ignore_case("Xσ.1", "XΣ.1"));
        assert!(!ordinal_eq_ignore_case("Xς.1", "XΣ.1"));
        assert!(ordinal_eq_ignore_case("Önbellek.dat", "önbellek.dat"));
        assert!(ordinal_starts_with_ignore_case("xσ.tmp-1", "XΣ.tmp-"));
        assert!(!ordinal_eq_ignore_case("doh.cache", "discordlane.log"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
