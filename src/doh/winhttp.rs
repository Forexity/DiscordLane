use super::wire::invalid;
use std::ffi::c_void;
use std::io::{self, ErrorKind};
use std::ptr::{self, NonNull};
use std::sync::OnceLock;
use std::time::Instant;

type Raw = *mut c_void;
const MAX_DOH_BODY: usize = 8192;
const SECURE: u32 = 0x0080_0000;
const NO_PROXY: u32 = 1;
const ENABLE_HTTP_PROTOCOL: u32 = 133;
const HTTP2: u32 = 1;
const DISABLE_FEATURE: u32 = 63;
const DISABLE_COOKIES_REDIRECTS_AUTH: u32 = 1 | 2 | 4;
const QUERY_STATUS_NUMERIC: u32 = 19 | 0x2000_0000;
const QUERY_CONTENT_TYPE: u32 = 1;
const QUERY_CUSTOM: u32 = 65535;
const HEADER_NOT_FOUND: i32 = 12150;

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access: u32,
        proxy: *const u16,
        bypass: *const u16,
        flags: u32,
    ) -> Raw;
    fn WinHttpSetOption(handle: Raw, option: u32, buffer: *mut c_void, length: u32) -> i32;
    fn WinHttpSetTimeouts(handle: Raw, resolve: i32, connect: i32, send: i32, receive: i32) -> i32;
    fn WinHttpConnect(session: Raw, server: *const u16, port: u16, reserved: u32) -> Raw;
    fn WinHttpOpenRequest(
        conn: Raw,
        verb: *const u16,
        path: *const u16,
        version: *const u16,
        referer: *const u16,
        types: *const *const u16,
        flags: u32,
    ) -> Raw;
    fn WinHttpSendRequest(
        req: Raw,
        headers: *const u16,
        header_len: u32,
        body: *mut c_void,
        body_len: u32,
        total: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(req: Raw, reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        req: Raw,
        query: u32,
        name: *const u16,
        buffer: *mut c_void,
        size: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(req: Raw, buffer: *mut c_void, size: u32, read: *mut u32) -> i32;
    fn WinHttpCloseHandle(handle: Raw) -> i32;
}

struct Handle(NonNull<c_void>);
impl Handle {
    fn new(value: Raw) -> io::Result<Self> {
        NonNull::new(value)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)
    }
    fn raw(&self) -> Raw {
        self.0.as_ptr()
    }
    fn option(&self, key: u32, mut value: u32) -> io::Result<()> {
        // WinHTTP copies this DWORD synchronously, without retaining the pointer.
        check(unsafe { WinHttpSetOption(self.raw(), key, (&raw mut value).cast(), 4) })
    }
    fn header(&self, query: u32, name: Option<&[u16]>) -> io::Result<String> {
        let mut buffer = [0u16; 256];
        let mut bytes = size_of_val(&buffer) as u32;
        // bytes is the capacity on entry and the number of bytes copied on success.
        check(unsafe {
            WinHttpQueryHeaders(
                self.raw(),
                query,
                name.map_or(ptr::null(), |n| n.as_ptr()),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
                ptr::null_mut(),
            )
        })?;
        if !bytes.is_multiple_of(2) || bytes as usize > size_of_val(&buffer) {
            return Err(invalid("malformed WinHTTP header length"));
        }
        let text = String::from_utf16(&buffer[..bytes as usize / 2])
            .map_err(|_| invalid("invalid header encoding"))?;
        Ok(text.trim_end_matches('\0').to_owned())
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // This type exclusively owns a handle from a successful WinHttp* constructor.
        unsafe {
            WinHttpCloseHandle(self.raw());
        }
    }
}
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

struct SharedSession(NonNull<c_void>);

// SAFETY: Per Microsoft WinHTTP docs, a WinHTTP session handle (HINTERNET from WinHttpOpen)
// is thread-safe for concurrent WinHttpConnect calls; request handles are never shared across threads.
unsafe impl Send for SharedSession {}
unsafe impl Sync for SharedSession {}

fn shared_session() -> io::Result<Raw> {
    static SESSION: OnceLock<SharedSession> = OnceLock::new();
    if let Some(s) = SESSION.get() {
        return Ok(s.0.as_ptr());
    }
    let agent = wide("discordlane/0.1");
    // SAFETY: `agent` is a NUL-terminated UTF-16 buffer outliving the synchronous WinHttpOpen call.
    let raw = unsafe { WinHttpOpen(agent.as_ptr(), NO_PROXY, ptr::null(), ptr::null(), 0) };
    let handle = Handle::new(raw)?;
    handle.option(ENABLE_HTTP_PROTOCOL, HTTP2)?;
    // SAFETY: `handle` is a valid session handle; timeouts are plain integers (resolve=0, connect=2500, send=2500, recv=3000).
    check(unsafe { WinHttpSetTimeouts(handle.raw(), 0, 2500, 2500, 3000) })?;
    let ptr = handle.0;
    match SESSION.set(SharedSession(ptr)) {
        Ok(()) => {
            std::mem::forget(handle);
            Ok(ptr.as_ptr())
        }
        Err(_) => {
            // Another thread initialized SESSION first; `handle` drops cleanly.
            Ok(SESSION.get().unwrap().0.as_ptr())
        }
    }
}

fn set_remaining(req: &Handle, deadline: Instant) -> io::Result<()> {
    let remain = deadline.saturating_duration_since(Instant::now());
    if remain.is_zero() {
        return Err(ErrorKind::TimedOut.into());
    }
    let ms = remain.as_millis().clamp(1, 3000) as i32;
    // SAFETY: request handle is private to this worker, values are finite milliseconds.
    check(unsafe { WinHttpSetTimeouts(req.raw(), ms, ms.min(2500), ms.min(2500), ms) })
}
pub(super) fn exchange(
    endpoint: &str,
    query: &[u8],
    deadline: Instant,
) -> io::Result<(Vec<u8>, u32)> {
    let server = wide(endpoint);
    let verb = wide("POST");
    let path = wide("/dns-query");
    let headers =
        wide("Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n");
    let size = u32::try_from(query.len()).map_err(|_| invalid("DNS query too large"))?;
    let session = shared_session()?;
    // SAFETY: `session` is a process-wide valid WinHTTP session; `server` outlives WinHttpConnect.
    let conn = Handle::new(unsafe { WinHttpConnect(session, server.as_ptr(), 443, 0) })?;
    // Declare the POST buffer before the request so all early returns close the
    // WinHTTP handle before freeing the buffer, even between Send and Receive.
    let mut body = query.to_vec();
    // SAFETY: `conn` is valid; `verb` and `path` are NUL-terminated UTF-16 strings; SECURE enforces TLS validation.
    let req = Handle::new(unsafe {
        WinHttpOpenRequest(
            conn.raw(),
            verb.as_ptr(),
            path.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            SECURE,
        )
    })?;
    req.option(ENABLE_HTTP_PROTOCOL, HTTP2)?;
    req.option(DISABLE_FEATURE, DISABLE_COOKIES_REDIRECTS_AUTH)?;
    set_remaining(&req, deadline)?;
    // SAFETY: `req`, `headers`, and `body` stay valid through synchronous WinHttpSendRequest & ReceiveResponse.
    check(unsafe {
        WinHttpSendRequest(
            req.raw(),
            headers.as_ptr(),
            (headers.len() - 1) as u32,
            body.as_mut_ptr().cast(),
            size,
            size,
            0,
        )
    })?;
    set_remaining(&req, deadline)?;
    // SAFETY: Synchronous response retrieval on exclusively owned `req`.
    check(unsafe { WinHttpReceiveResponse(req.raw(), ptr::null_mut()) })?;
    let mut status = 0u32;
    let mut length = 4;
    // SAFETY: `status` is a 4-byte u32 matching WINHTTP_QUERY_FLAG_NUMBER.
    check(unsafe {
        WinHttpQueryHeaders(
            req.raw(),
            QUERY_STATUS_NUMERIC,
            ptr::null(),
            (&raw mut status).cast(),
            &mut length,
            ptr::null_mut(),
        )
    })?;
    if status != 200 {
        let kind = if status >= 500 || status == 429 {
            ErrorKind::WouldBlock
        } else {
            ErrorKind::InvalidData
        };
        return Err(io::Error::new(kind, format!("DoH HTTP {status}")));
    }
    let mime = req.header(QUERY_CONTENT_TYPE, None)?;
    if !mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/dns-message")
    {
        return Err(invalid("unexpected DoH Content-Type"));
    }
    let age_name = wide("Age");
    let age = match req.header(QUERY_CUSTOM, Some(&age_name)) {
        Ok(age) => age
            .trim()
            .parse::<u64>()
            .map_err(|_| invalid("invalid HTTP Age"))?
            .min(u32::MAX.into()) as u32,
        Err(e) if e.raw_os_error() == Some(HEADER_NOT_FOUND) => 0,
        Err(e) => return Err(e),
    };
    let mut result = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        set_remaining(&req, deadline)?;
        let mut read = 0u32;
        // SAFETY: `buffer` is valid for `buffer.len()` bytes; `read` receives bytes copied.
        check(unsafe {
            WinHttpReadData(
                req.raw(),
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut read,
            )
        })?;
        if read == 0 {
            return Ok((result, age));
        }
        let chunk = buffer
            .get(..read as usize)
            .ok_or(invalid("invalid WinHTTP byte count"))?;
        if result.len() + chunk.len() > MAX_DOH_BODY {
            return Err(invalid("oversized DoH response"));
        }
        result.extend_from_slice(chunk);
    }
}
