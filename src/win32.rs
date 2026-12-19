//! Centralized Windows FFI helpers for DLL hardening, trusted System32 paths,
//! exclusive non-inheritable loopback sockets, TCP keepalive, DNS flush, and elevation.
#![deny(unsafe_op_in_unsafe_fn)]

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(windows)]
pub(crate) mod files;

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{OsString, c_void};
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
    use std::ptr;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 23;
    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_EXCLUSIVEADDRUSE: i32 = -5;
    const SO_ERROR: i32 = 0x1007;
    const FIONBIO: i32 = 0x8004_667e_u32 as i32;
    const WSAEWOULDBLOCK: i32 = 10035;
    const WSAEINPROGRESS: i32 = 10036;
    const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
    const INVALID_SOCKET: usize = !0usize;
    const SOCKET_ERROR: i32 = -1;
    const LISTEN_BACKLOG: i32 = 0x7fff;
    const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    pub const POLLRDNORM: i16 = 0x0100;
    pub const POLLWRNORM: i16 = 0x0010;
    pub const POLLERR: i16 = 0x0001;
    pub const POLLHUP: i16 = 0x0002;
    pub const POLLNVAL: i16 = 0x0004;

    #[repr(C)]
    pub struct WsaPollFd {
        pub fd: usize,
        pub events: i16,
        pub revents: i16,
    }

    #[repr(C)]
    struct FdSet1 {
        fd_count: u32,
        fd_array: [usize; 1],
    }

    #[repr(C)]
    struct TimeVal {
        tv_sec: i32,
        tv_usec: i32,
    }

    /// Matches Win64 (`_WIN64`) `WSADATA` layout (408 bytes).
    #[repr(C)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        i_max_sockets: u16,
        i_max_udp_dg: u16,
        lp_vendor_info: *mut u8,
        sz_description: [u8; 257],
        sz_system_status: [u8; 129],
    }

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    struct TcpKeepalive {
        onoff: u32,
        keepalivetime: u32,
        keepaliveinterval: u32,
    }

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(w_version_requested: u16, lp_wsa_data: *mut WsaData) -> i32;
        fn WSAGetLastError() -> i32;
        fn WSASocketW(
            af: i32,
            kind: i32,
            protocol: i32,
            lp_protocol_info: *mut c_void,
            g: u32,
            dw_flags: u32,
        ) -> usize;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn getsockopt(s: usize, level: i32, optname: i32, optval: *mut u8, optlen: *mut i32)
        -> i32;
        fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32;
        fn bind(s: usize, name: *const c_void, namelen: i32) -> i32;
        fn connect(s: usize, name: *const c_void, namelen: i32) -> i32;
        fn listen(s: usize, backlog: i32) -> i32;
        fn closesocket(s: usize) -> i32;
        fn select(
            nfds: i32,
            readfds: *mut FdSet1,
            writefds: *mut FdSet1,
            exceptfds: *mut FdSet1,
            timeout: *const TimeVal,
        ) -> i32;
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
            lp_completion_routine: *mut c_void,
        ) -> i32;
        fn WSAPoll(fd_array: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
    }

    fn ensure_winsock() -> io::Result<()> {
        use std::sync::OnceLock;
        static INIT: OnceLock<Result<(), i32>> = OnceLock::new();
        let res = INIT.get_or_init(|| {
            // SAFETY: WsaData is a plain C struct; zeroed is valid before WSAStartup fills it.
            let mut data: WsaData = unsafe { zeroed() };
            // SAFETY: Passing a valid mutable pointer to WsaData for Winsock 2.2 initialization.
            let rc = unsafe { WSAStartup(0x0202, &mut data) };
            if rc == 0 { Ok(()) } else { Err(rc) }
        });
        res.map_err(io::Error::from_raw_os_error)
    }

    struct SocketGuard(usize);
    impl SocketGuard {
        fn into_raw(self) -> usize {
            let s = self.0;
            std::mem::forget(self);
            s
        }
    }
    impl Drop for SocketGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_SOCKET {
                // SAFETY: Owned raw Winsock handle that was not transferred to TcpListener.
                unsafe {
                    closesocket(self.0);
                }
            }
        }
    }

    fn wsa_err() -> io::Error {
        // SAFETY: WSAGetLastError is thread-local and always safe to call after a Winsock error.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    /// Restrict subsequent dynamic DLL searches. The release binary's PE Load Configuration
    /// also requests System32 lookup for imports resolved before main.
    pub fn harden_dll_search_path() {
        // SAFETY: SetDefaultDllDirectories takes a plain bitmask flag.
        let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }

    /// Return the authoritative System32 directory via `GetSystemDirectoryW` (independent of `%SystemRoot%`).
    pub fn system32_dir() -> io::Result<PathBuf> {
        let mut buf = [0u16; 260];
        // SAFETY: `buf` has capacity 260 UTF-16 code units matching the length argument.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if len < buf.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buf[..len])));
        }
        let mut big = vec![0u16; len + 1];
        // SAFETY: `big` has length `len + 1` as requested by the first GetSystemDirectoryW call.
        let len2 = unsafe { GetSystemDirectoryW(big.as_mut_ptr(), big.len() as u32) } as usize;
        if len2 == 0 || len2 >= big.len() {
            return Err(io::Error::last_os_error());
        }
        Ok(PathBuf::from(OsString::from_wide(&big[..len2])))
    }

    /// Bind a non-inheritable TCP listener on a loopback address with SO_EXCLUSIVEADDRUSE enabled.
    pub fn bind_exclusive_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to bind non-loopback address",
            ));
        }
        ensure_winsock()?;

        let family = match addr.ip() {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        // SAFETY: Winsock is initialized; WSASocketW creates a non-inheritable overlapped stream socket.
        let raw = unsafe {
            WSASocketW(
                family,
                SOCK_STREAM,
                IPPROTO_TCP,
                ptr::null_mut(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw == INVALID_SOCKET {
            return Err(wsa_err());
        }
        let guard = SocketGuard(raw);

        let exclusive: i32 = 1;
        // SAFETY: `exclusive` is a valid 4-byte i32 for SO_EXCLUSIVEADDRUSE.
        let rc = unsafe {
            setsockopt(
                guard.0,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw const exclusive).cast(),
                size_of::<i32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(wsa_err());
        }

        let bind_rc = match addr {
            SocketAddr::V4(v4) => {
                let ip: Ipv4Addr = *v4.ip();
                let sa = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: v4.port().to_be(),
                    sin_addr: ip.octets(),
                    sin_zero: [0; 8],
                };
                // SAFETY: `sa` matches SOCKADDR_IN layout and size.
                unsafe {
                    bind(
                        guard.0,
                        (&raw const sa).cast(),
                        size_of::<SockAddrIn>() as i32,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let ip: Ipv6Addr = *v6.ip();
                let sa = SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: ip.octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: `sa` matches SOCKADDR_IN6 layout and size.
                unsafe {
                    bind(
                        guard.0,
                        (&raw const sa).cast(),
                        size_of::<SockAddrIn6>() as i32,
                    )
                }
            }
        };
        if bind_rc == SOCKET_ERROR {
            return Err(wsa_err());
        }

        // SAFETY: Bound stream socket ready to listen.
        if unsafe { listen(guard.0, LISTEN_BACKLOG) } == SOCKET_ERROR {
            return Err(wsa_err());
        }

        let owned = guard.into_raw();
        // SAFETY: `owned` is a valid, exclusively owned, listening Winsock TCP socket.
        Ok(unsafe { TcpListener::from_raw_socket(owned as RawSocket) })
    }

    /// Enable OS TCP keepalive probes to reclaim dead peers without killing idle WebSockets.
    pub fn enable_tcp_keepalive(
        stream: &TcpStream,
        idle_ms: u32,
        interval_ms: u32,
    ) -> io::Result<()> {
        let vals = TcpKeepalive {
            onoff: 1,
            keepalivetime: idle_ms,
            keepaliveinterval: interval_ms,
        };
        let mut returned: u32 = 0;
        // SAFETY: Valid borrowed raw socket handle and valid TcpKeepalive input buffer.
        let rc = unsafe {
            WSAIoctl(
                stream.as_raw_socket() as usize,
                SIO_KEEPALIVE_VALS,
                (&raw const vals).cast(),
                size_of::<TcpKeepalive>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(())
        }
    }

    struct LibGuard(*mut c_void);
    impl Drop for LibGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Owned HMODULE returned by LoadLibraryExW.
                unsafe {
                    FreeLibrary(self.0);
                }
            }
        }
    }

    /// Flush the Windows DNS client resolver cache via System32\dnsapi.dll.
    pub fn flush_dns_cache() -> io::Result<()> {
        let dll_name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
        // SAFETY: `dll_name` is NUL-terminated UTF-16; LOAD_LIBRARY_SEARCH_SYSTEM32 blocks DLL planting.
        let module = unsafe {
            LoadLibraryExW(
                dll_name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _lib = LibGuard(module);
        // SAFETY: Valid HMODULE and NUL-terminated ASCII export name.
        let sym = unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) };
        if sym.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: DnsFlushResolverCache in dnsapi.dll has signature `extern "system" fn() -> i32`.
        let func: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(sym) };
        // SAFETY: Valid resolved export pointer while `_lib` holds the module loaded.
        let ok = unsafe { func() };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Wait for readiness on up to two TCP sockets using Winsock `WSAPoll`.
    /// Only sockets with non-zero `events` are passed to `WSAPoll` so an inactive
    /// half-closed socket with persistent `POLLHUP` cannot cause 0 ms busy-spins (B1).
    pub fn poll_sockets(
        a: &TcpStream,
        a_events: i16,
        b: &TcpStream,
        b_events: i16,
        timeout_ms: i32,
    ) -> io::Result<(i16, i16)> {
        let mut fds = [
            WsaPollFd {
                fd: 0,
                events: 0,
                revents: 0,
            },
            WsaPollFd {
                fd: 0,
                events: 0,
                revents: 0,
            },
        ];
        let mut nfds = 0usize;
        let mut idx_a = None;
        let mut idx_b = None;
        if a_events != 0 {
            idx_a = Some(nfds);
            fds[nfds] = WsaPollFd {
                fd: a.as_raw_socket() as usize,
                events: a_events,
                revents: 0,
            };
            nfds += 1;
        }
        if b_events != 0 {
            idx_b = Some(nfds);
            fds[nfds] = WsaPollFd {
                fd: b.as_raw_socket() as usize,
                events: b_events,
                revents: 0,
            };
            nfds += 1;
        }
        if nfds == 0 {
            return Ok((0, 0));
        }
        // SAFETY: `fds[..nfds]` holds `nfds` (1 or 2) valid borrowed Winsock descriptors.
        let rc = unsafe { WSAPoll(fds.as_mut_ptr(), nfds as u32, timeout_ms) };
        if rc == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            let rev_a = idx_a.map_or(0, |i| fds[i].revents);
            let rev_b = idx_b.map_or(0, |i| fds[i].revents);
            Ok((rev_a, rev_b))
        }
    }

    /// Wait for readiness on a listening TCP socket using `WSAPoll`.
    pub fn poll_listener(listener: &TcpListener, timeout_ms: i32) -> io::Result<bool> {
        let mut fds = [WsaPollFd {
            fd: listener.as_raw_socket() as usize,
            events: POLLRDNORM,
            revents: 0,
        }];
        // SAFETY: `fds` holds one valid borrowed Winsock listening socket descriptor.
        let rc = unsafe { WSAPoll(fds.as_mut_ptr(), 1, timeout_ms) };
        if rc == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(rc > 0 && fds[0].revents != 0)
        }
    }

    /// Wait for readiness on a single TCP stream using `WSAPoll`.
    pub fn poll_stream(stream: &TcpStream, events: i16, timeout_ms: i32) -> io::Result<i16> {
        let mut fds = [WsaPollFd {
            fd: stream.as_raw_socket() as usize,
            events,
            revents: 0,
        }];
        // SAFETY: `fds` holds one valid borrowed Winsock stream socket descriptor.
        let rc = unsafe { WSAPoll(fds.as_mut_ptr(), 1, timeout_ms) };
        if rc == SOCKET_ERROR {
            Err(wsa_err())
        } else if rc == 0 {
            Ok(0)
        } else {
            Ok(fds[0].revents)
        }
    }

    /// R4-4 & R4-5: Non-blocking, non-inheritable TCP connect bounded by an aggregate `deadline`
    /// and optional cancellation `stop` flag using `select()` (works uniformly across all Windows
    /// 10/11 builds without leaving a blocking socket in Winsock's post-timeout indeterminate state).
    pub fn connect_tcp_deadline(
        addr: SocketAddr,
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> io::Result<TcpStream> {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        ensure_winsock()?;
        let family = match addr.ip() {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        // SAFETY: Winsock is initialized; creates a non-inheritable overlapped TCP stream socket.
        let raw = unsafe {
            WSASocketW(
                family,
                SOCK_STREAM,
                IPPROTO_TCP,
                ptr::null_mut(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw == INVALID_SOCKET {
            return Err(wsa_err());
        }
        let guard = SocketGuard(raw);
        let mut nonblocking: u32 = 1;
        // SAFETY: Valid owned socket and pointer to 32-bit FIONBIO flag.
        if unsafe { ioctlsocket(guard.0, FIONBIO, &mut nonblocking) } == SOCKET_ERROR {
            return Err(wsa_err());
        }
        let rc = match addr {
            SocketAddr::V4(v4) => {
                let sa = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: v4.port().to_be(),
                    sin_addr: v4.ip().octets(),
                    sin_zero: [0; 8],
                };
                // SAFETY: `sa` matches SOCKADDR_IN layout and size.
                unsafe {
                    connect(
                        guard.0,
                        (&raw const sa).cast(),
                        size_of::<SockAddrIn>() as i32,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let sa = SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: `sa` matches SOCKADDR_IN6 layout and size.
                unsafe {
                    connect(
                        guard.0,
                        (&raw const sa).cast(),
                        size_of::<SockAddrIn6>() as i32,
                    )
                }
            }
        };
        if rc == SOCKET_ERROR {
            // SAFETY: Thread-local Winsock error immediately following `connect`.
            let code = unsafe { WSAGetLastError() };
            if code != WSAEWOULDBLOCK && code != WSAEINPROGRESS {
                return Err(io::Error::from_raw_os_error(code));
            }
            loop {
                if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(io::ErrorKind::TimedOut.into());
                };
                if rem.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let slice = if stop.is_some() {
                    rem.min(Duration::from_millis(100))
                } else {
                    rem
                };
                let tv = TimeVal {
                    tv_sec: slice.as_secs().min(i32::MAX as u64) as i32,
                    tv_usec: slice.subsec_micros() as i32,
                };
                let mut wfds = FdSet1 {
                    fd_count: 1,
                    fd_array: [guard.0],
                };
                let mut efds = FdSet1 {
                    fd_count: 1,
                    fd_array: [guard.0],
                };
                // SAFETY: Valid single-entry Winsock FD_SETs and TimeVal for owned non-blocking socket.
                let sel = unsafe { select(0, ptr::null_mut(), &mut wfds, &mut efds, &tv) };
                if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if sel == SOCKET_ERROR {
                    return Err(wsa_err());
                }
                if sel == 0 {
                    continue;
                }
                let mut so_err: i32 = 0;
                let mut len: i32 = size_of::<i32>() as i32;
                // SAFETY: Valid 4-byte `i32` buffer for `SO_ERROR`.
                if unsafe {
                    getsockopt(
                        guard.0,
                        SOL_SOCKET,
                        SO_ERROR,
                        (&raw mut so_err).cast(),
                        &mut len,
                    )
                } == SOCKET_ERROR
                {
                    return Err(wsa_err());
                }
                if so_err != 0 {
                    return Err(io::Error::from_raw_os_error(so_err));
                }
                if efds.fd_count > 0 {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                if wfds.fd_count > 0 {
                    break;
                }
            }
        }
        let mut blocking: u32 = 0;
        // SAFETY: Valid owned socket and pointer to 32-bit FIONBIO flag.
        if unsafe { ioctlsocket(guard.0, FIONBIO, &mut blocking) } == SOCKET_ERROR {
            return Err(wsa_err());
        }
        let owned = guard.into_raw();
        // SAFETY: `owned` is a valid, connected, exclusively owned Winsock TCP socket.
        Ok(unsafe { TcpStream::from_raw_socket(owned as RawSocket) })
    }

    /// Return true if the current process token is elevated (Administrator).
    pub fn is_elevated() -> bool {
        let mut token: *mut c_void = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle; OpenProcessToken writes `token`.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        // SAFETY: `token` is a valid token handle; `elevation` matches TOKEN_ELEVATION.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&raw mut elevation).cast(),
                size_of::<TokenElevation>() as u32,
                &mut ret_len,
            )
        };
        // SAFETY: Closing owned handle returned by OpenProcessToken.
        unsafe {
            CloseHandle(token);
        }
        ok != 0 && elevation.token_is_elevated != 0
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn harden_dll_search_path() {}

    pub fn system32_dir() -> io::Result<PathBuf> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "Windows only"))
    }

    pub fn bind_exclusive_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to bind non-loopback address",
            ));
        }
        TcpListener::bind(addr)
    }

    pub fn enable_tcp_keepalive(_: &TcpStream, _: u32, _: u32) -> io::Result<()> {
        Ok(())
    }

    pub fn flush_dns_cache() -> io::Result<()> {
        Ok(())
    }

    pub const POLLRDNORM: i16 = 0x0100;
    pub const POLLWRNORM: i16 = 0x0010;
    pub const POLLERR: i16 = 0x0001;
    pub const POLLHUP: i16 = 0x0002;
    pub const POLLNVAL: i16 = 0x0004;

    pub fn poll_sockets(
        _: &TcpStream,
        _: i16,
        _: &TcpStream,
        _: i16,
        _: i32,
    ) -> io::Result<(i16, i16)> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "Windows only"))
    }

    pub fn poll_listener(_: &TcpListener, _: i32) -> io::Result<bool> {
        Ok(true)
    }

    pub fn poll_stream(_: &TcpStream, events: i16, _: i32) -> io::Result<i16> {
        Ok(events)
    }

    pub fn connect_tcp_deadline(
        addr: SocketAddr,
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> io::Result<TcpStream> {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::ErrorKind::TimedOut.into());
        };
        TcpStream::connect_timeout(&addr, rem)
    }

    pub fn is_elevated() -> bool {
        false
    }
}

pub use imp::{
    POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, POLLWRNORM, bind_exclusive_tcp, connect_tcp_deadline,
    enable_tcp_keepalive, flush_dns_cache, harden_dll_search_path, is_elevated, poll_listener,
    poll_sockets, poll_stream, system32_dir,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn refuses_non_loopback_bind() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let err = bind_exclusive_tcp(addr).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn binds_loopback_exclusively() {
        let listener = bind_exclusive_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(port > 0);
        assert!(
            bind_exclusive_tcp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
                .is_err()
        );
    }

    #[test]
    fn connect_tcp_deadline_connects_honors_stop_and_reports_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = AtomicBool::new(false);
        let s = connect_tcp_deadline(addr, Instant::now() + Duration::from_secs(2), Some(&stop))
            .unwrap();
        drop(s);
        drop(listener);

        let stopped = AtomicBool::new(true);
        assert_eq!(
            connect_tcp_deadline(
                addr,
                Instant::now() + Duration::from_secs(2),
                Some(&stopped)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            connect_tcp_deadline(addr, Instant::now(), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
}
