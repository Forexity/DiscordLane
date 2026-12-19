//! Optional loopback HTTP (:80) to HTTPS temporary (302) redirector for
//! allowlisted Discord hostnames (e.g. legacy http://discord.gg/... invite links).
//! Never emits permanent 301 redirects so pilot rollbacks leave no browser cache.

use crate::config::{DomainPolicy, normalize_sni_hostname};
use crate::forwarder::{
    BIND_RETRY_WINDOW, LISTENER_RETRY, accept_until_stopped, supervise_listener,
};
use crate::win32::{POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, POLLWRNORM, poll_stream};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_HTTP_CONNS: usize = 64;
const MAX_REQ_BYTES: usize = 4096;
const MAX_METHOD_BYTES: usize = 64;
const MAX_TARGET_BYTES: usize = 2048;
const HTTP_DEADLINE: Duration = Duration::from_secs(5);
const DRAIN_DEADLINE: Duration = Duration::from_millis(50);
const MAX_DRAIN_BYTES: usize = 16 * 1024;
const STACK_BYTES: usize = 128 * 1024;

/// Receives bind warnings and recovery notices. The forwarder passes its rotating log.
pub(crate) type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// R4-8: Tracks active HTTP connection workers so shutdown waits for every worker to exit and
/// close its socket before the HTTP listener thread returns.
struct HttpTracker {
    count: Mutex<usize>,
    done: Condvar,
}

impl HttpTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            count: Mutex::new(0),
            done: Condvar::new(),
        })
    }

    fn try_enter(self: &Arc<Self>, limit: usize) -> Option<HttpGuard> {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(HttpGuard(Arc::clone(self)))
    }

    fn wait_zero(&self) {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            count = self.done.wait(count).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct HttpGuard(Arc<HttpTracker>);
impl Drop for HttpGuard {
    fn drop(&mut self) {
        let mut count = self.0.count.lock().unwrap_or_else(|e| e.into_inner());
        *count -= 1;
        if *count == 0 {
            self.0.done.notify_all();
        }
    }
}

pub fn spawn_http_redirector(
    addr: SocketAddr,
    policy: DomainPolicy,
    stop: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    spawn_until(
        addr,
        policy,
        stop,
        Instant::now() + BIND_RETRY_WINDOW,
        Arc::new(|msg: &str| crate::safe_eprintln!("{msg}")),
    )
}

pub(crate) fn spawn_until(
    addr: SocketAddr,
    policy: DomainPolicy,
    stop: Arc<AtomicBool>,
    deadline: Instant,
    log: Log,
) -> io::Result<thread::JoinHandle<()>> {
    spawn_supervised(addr, policy, stop, deadline, LISTENER_RETRY, log)
}

fn spawn_supervised(
    addr: SocketAddr,
    policy: DomainPolicy,
    stop: Arc<AtomicBool>,
    deadline: Instant,
    retry: (Duration, Duration),
    log: Log,
) -> io::Result<thread::JoinHandle<()>> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "HTTP redirector must bind loopback only",
        ));
    }
    thread::Builder::new()
        .name(format!("discordlane-http-{addr}"))
        .stack_size(STACK_BYTES)
        .spawn(move || {
            // M-6: TIME_WAIT after an upgrade or a later port conflict must neither delay HTTPS
            // nor disable redirects for the rest of the run.
            supervise_listener(
                addr,
                &stop,
                deadline,
                retry,
                "HTTP redirector",
                &*log,
                |listener| accept_http(listener, policy, Arc::clone(&stop)),
            );
        })
}

fn accept_http(listener: TcpListener, policy: DomainPolicy, stop: Arc<AtomicBool>) {
    let tracker = HttpTracker::new();
    while let Some(stream) = accept_until_stopped(&listener, &stop, |_| {}) {
        // L3 & R4-8: Acquire slot guard BEFORE spawning so spawn failures cleanly decrement.
        let Some(guard) = tracker.try_enter(MAX_HTTP_CONNS) else {
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        };
        let worker_stop = Arc::clone(&stop);
        let _ = thread::Builder::new()
            .name("discordlane-http-conn".into())
            .stack_size(STACK_BYTES)
            .spawn(move || {
                let _g = guard;
                handle_http(stream, policy, &worker_stop);
            });
    }
    // Wait for every cancellation-aware HTTP worker to exit so sockets are closed before return.
    tracker.wait_zero();
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn handle_http(mut stream: TcpStream, policy: DomainPolicy, stop: &AtomicBool) {
    if stream.set_nonblocking(true).is_err() {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    let deadline = Instant::now() + HTTP_DEADLINE;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if stop.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        if remaining.is_zero() {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        let slice_ms = remaining.min(Duration::from_millis(100)).as_millis().max(1) as i32;
        let rev = match poll_stream(&stream, POLLRDNORM, slice_ms) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        };
        if stop.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        if rev & POLLNVAL != 0 {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        if rev & (POLLRDNORM | POLLHUP | POLLERR) == 0 {
            continue;
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                // CDX-R1-26: Locate the first header terminator at byte level before enforcing
                // MAX_REQ_BYTES so coalesced pipelined data/bodies never cause spurious 431/400.
                let take = n.min(MAX_REQ_BYTES.saturating_sub(buf.len()) + 4);
                buf.extend_from_slice(&tmp[..take]);
                if let Some(end) = find_header_end(&buf) {
                    if end > MAX_REQ_BYTES {
                        send_response_and_drain(
                            &mut stream,
                            &err_resp(oversized_status(&buf[..end])),
                            stop,
                        );
                        return;
                    }
                    buf.truncate(end);
                    break;
                }
                if buf.len() > MAX_REQ_BYTES || take < n {
                    send_response_and_drain(&mut stream, &err_resp(oversized_status(&buf)), stop);
                    return;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                continue;
            }
            Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        }
    }

    if stop.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    let response = build_redirect_response(&buf, policy);
    send_response_and_drain(&mut stream, &response, stop);
}

/// RFC 9112 §9.6, CDX-R2-5, CDX-R2-12 & R4-8: Write the complete response non-blockingly,
/// half-close the write side, and drain buffered unread bytes under ONE aggregate deadline and
/// byte ceiling before closing so neither pipelined nor oversized requests suffer TCP RST or
/// slow-drip slot retention.
fn send_response_and_drain(stream: &mut TcpStream, response: &str, stop: &AtomicBool) {
    let write_deadline = Instant::now() + HTTP_DEADLINE;
    let mut rem_bytes = response.as_bytes();
    while !rem_bytes.is_empty() {
        if stop.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        let Some(remaining) = write_deadline.checked_duration_since(Instant::now()) else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        if remaining.is_zero() {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        let slice_ms = remaining.min(Duration::from_millis(100)).as_millis().max(1) as i32;
        let rev = match poll_stream(stream, POLLWRNORM, slice_ms) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        };
        if stop.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        if rev & POLLNVAL != 0 {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        // R5-2: On Windows, WSAPoll reports POLLWRNORM | POLLHUP when a client legitimately
        // half-closed its write side after sending the request (Shutdown::Write). Still attempt
        // stream.write() and let actual write errors handle an aborted connection.
        if rev & (POLLWRNORM | POLLERR | POLLHUP) == 0 {
            continue;
        }
        match stream.write(rem_bytes) {
            Ok(0) => break,
            Ok(n) => rem_bytes = &rem_bytes[n..],
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                if rev & (POLLWRNORM | POLLERR) == 0 {
                    thread::sleep(Duration::from_millis(5).min(remaining));
                }
                continue;
            }
            Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        }
    }
    let _ = stream.shutdown(Shutdown::Write);
    let drain_end = Instant::now() + DRAIN_DEADLINE;
    let mut tmp = [0u8; 1024];
    let mut drained = 0usize;
    while drained < MAX_DRAIN_BYTES {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(remaining) = drain_end.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let slice_ms = remaining.as_millis().max(1) as i32;
        let rev = match poll_stream(stream, POLLRDNORM, slice_ms) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if stop.load(Ordering::Acquire) {
            break;
        }
        if rev & POLLNVAL != 0 || rev & (POLLRDNORM | POLLHUP | POLLERR) == 0 {
            break;
        }
        let cap = tmp.len().min(MAX_DRAIN_BYTES - drained);
        match stream.read(&mut tmp[..cap]) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                continue;
            }
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

/// RFC 9110 §5.6.2 token byte check, used for methods, header names, and transfer codings.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token_bytes(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().copied().all(is_token_byte)
}

fn is_token(name: &str) -> bool {
    is_token_bytes(name.as_bytes())
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

#[derive(Debug, PartialEq, Eq)]
enum HostKind {
    Empty,
    EmptyHostWithColon,
    Dns(String),
    Ipv4(std::net::Ipv4Addr),
    Ipv6(std::net::Ipv6Addr),
    IpFuture(String),
    RegName(String),
}

type HttpHost = (HostKind, Option<u16>);

fn parse_port_opt(port_str: &str) -> Option<Option<u16>> {
    if port_str.is_empty() {
        return Some(None);
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Some(port_str.parse::<u16>().ok()?))
}

/// L14-2: Validate RFC 3986 §3.2.2 `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`.
fn is_valid_ipvfuture(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(['v', 'V']) else {
        return false;
    };
    let Some((ver, addr)) = rest.split_once('.') else {
        return false;
    };
    !ver.is_empty()
        && ver.bytes().all(|b| b.is_ascii_hexdigit())
        && !addr.is_empty()
        && addr
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b))
}

/// Validate RFC 3986 §3.2.2 `reg-name = *( unreserved / pct-encoded / sub-delims )`.
fn is_valid_reg_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
        } else if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// L9-5, L11-1, L12-2 & L14-2: Parse an RFC 9110 §7.2 / RFC 3986 §3.2.2–3.2.3 `Host` header or
/// HTTP authority supporting registered DNS names, general RFC 3986 `reg-name` values (including
/// empty Host), IPv4 literals, and bracketed IPv6 / IPvFuture literals (`[::1]`, `[v1.a]`), with
/// omitted port, empty `:`, or any all-ASCII-digit `u16` port (including leading zeros).
fn parse_http_host(raw: &str) -> Option<HttpHost> {
    if let Some(after_open) = raw.strip_prefix('[') {
        let (inside, rest) = after_open.split_once(']')?;
        let kind = if let Ok(ip) = inside.parse::<std::net::Ipv6Addr>() {
            HostKind::Ipv6(ip)
        } else if is_valid_ipvfuture(inside) {
            HostKind::IpFuture(inside.to_ascii_lowercase())
        } else {
            return None;
        };
        let port = if rest.is_empty() {
            None
        } else {
            parse_port_opt(rest.strip_prefix(':')?)?
        };
        return Some((kind, port));
    }
    if raw.is_empty() {
        return Some((HostKind::Empty, None));
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((h, port_str)) => (h, parse_port_opt(port_str)?),
        None => (raw, None),
    };
    if host.is_empty() {
        return Some((HostKind::EmptyHostWithColon, port));
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Some((HostKind::Ipv4(ip), port));
    }
    if let Ok(dns) = normalize_sni_hostname(host) {
        return Some((HostKind::Dns(dns), port));
    }
    if is_valid_reg_name(host) {
        return Some((HostKind::RegName(host.to_ascii_lowercase()), port));
    }
    None
}

/// L9-6: Validate RFC 9112 §3.2.1 `origin-form = absolute-path [ "?" query ]` against RFC 3986
/// `pchar` and `pct-encoded` (`% HEXDIG HEXDIG`) rules, rejecting fragments `#`, malformed
/// percent-encoding (`%ZZ`, `%2`), backslashes, and protocol-relative `//`.
fn is_valid_origin_form(s: &str) -> bool {
    if !s.starts_with('/') || s.starts_with("//") {
        return false;
    }
    let (path_part, query_part) = match s.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (s, None),
    };
    let is_pchar_unencoded = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b);
    let check_part = |part: &str, allow_qmark: bool| {
        let bytes = part.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'%' {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    return false;
                }
                i += 3;
            } else if b == b'/' || is_pchar_unencoded(b) || (allow_qmark && b == b'?') {
                i += 1;
            } else {
                return false;
            }
        }
        true
    };
    check_part(path_part, false) && query_part.is_none_or(|q| check_part(q, true))
}

/// L10-3, L11-2 & L12-3: Distinguish RFC 9112 §3 `501 Not Implemented` (excessive method token),
/// `414 URI Too Long` (excessive request-target), `400 Bad Request` (malformed/oversized HTTP
/// version or syntax), and `431 Request Header Fields Too Large` (valid request-line within
/// per-component bounds while header fields push the block over `MAX_REQ_BYTES`).
fn oversized_status(buf: &[u8]) -> &'static str {
    let line_end = buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(buf.len());
    let req_line = &buf[..line_end];
    match req_line.iter().position(|&b| b == b' ') {
        None => {
            if req_line.len() > MAX_METHOD_BYTES && is_token_bytes(req_line) {
                "501 Not Implemented"
            } else {
                "400 Bad Request"
            }
        }
        Some(sp1) => {
            let method = &req_line[..sp1];
            if !is_token_bytes(method) {
                return "400 Bad Request";
            }
            if method.len() > MAX_METHOD_BYTES {
                return "501 Not Implemented";
            }
            let rest = &req_line[sp1 + 1..];
            let Some(sp2) = rest.iter().position(|&b| b == b' ') else {
                return if rest.len() > MAX_TARGET_BYTES {
                    "414 URI Too Long"
                } else {
                    "400 Bad Request"
                };
            };
            let target = &rest[..sp2];
            if target.is_empty() {
                return "400 Bad Request";
            }
            if target.len() > MAX_TARGET_BYTES {
                return "414 URI Too Long";
            }
            let version = &rest[sp2 + 1..];
            if version != b"HTTP/1.1" && version != b"HTTP/1.0" {
                return "400 Bad Request";
            }
            "431 Request Header Fields Too Large"
        }
    }
}

/// L10-4: Formats a Unix timestamp as an RFC 9110 §5.6.7 IMF-fixdate value (UTC/GMT).
fn format_http_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let dow = DAYS[(days % 7) as usize];
    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!(
        "{dow}, {d:02} {} {year:04} {hour:02}:{minute:02}:{second:02} GMT",
        MONTHS[(m - 1) as usize]
    )
}

fn current_date_header() -> String {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => format!("Date: {}\r\n", format_http_date(d.as_secs())),
        Err(_) => String::new(),
    }
}

pub fn build_redirect_response(raw_request: &[u8], policy: DomainPolicy) -> String {
    // L-19b, CDX-R1-26, L10-3, L11-2 & L11-3: Locate the first byte-level header terminator
    // before size checks, classify oversized method/target/headers per RFC 9112 §3, and parse
    // header lines at the byte level so permitted RFC 9110 §5.5 `obs-text` octets (0x80..=0xff)
    // in unrelated header values are accepted.
    let Some(header_end) = find_header_end(raw_request) else {
        if raw_request.len() > MAX_REQ_BYTES {
            return err_resp(oversized_status(raw_request));
        }
        return err_resp("400 Bad Request");
    };
    if header_end > MAX_REQ_BYTES {
        return err_resp(oversized_status(&raw_request[..header_end]));
    }
    let header_block = &raw_request[..header_end - 4];
    let mut lines = Vec::new();
    let mut pos = 0;
    while let Some(rel) = header_block[pos..].windows(2).position(|w| w == b"\r\n") {
        lines.push(&header_block[pos..pos + rel]);
        pos += rel + 2;
    }
    lines.push(&header_block[pos..]);
    let mut line_iter = lines.into_iter();
    let Some(req_line_bytes) = line_iter.next() else {
        return err_resp("400 Bad Request");
    };
    let Ok(req_line) = std::str::from_utf8(req_line_bytes) else {
        return err_resp("400 Bad Request");
    };
    let mut parts = req_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return err_resp("400 Bad Request");
    };
    if !is_token(method) || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return err_resp("400 Bad Request");
    }
    if method.len() > MAX_METHOD_BYTES {
        return err_resp("501 Not Implemented");
    }
    if target.len() > MAX_TARGET_BYTES {
        return err_resp("414 URI Too Long");
    }

    // L-4, L7-4, L10-2 & L11-3: Parse and validate all header lines and RFC 9112 §6.3 framing
    // BEFORE returning 405 Method Not Allowed so malformed requests always receive 400.
    let mut host_header: Option<&str> = None;
    let mut content_length: Option<u64> = None;
    let mut saw_transfer_encoding = false;
    let mut transfer_codings: Vec<String> = Vec::new();
    for line in line_iter {
        // L-19b: RFC 9112 §5.1 forbids whitespace before the colon; obsolete line folding
        // and lines without a field name are rejected too.
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return err_resp("400 Bad Request");
        };
        let name_bytes = &line[..colon];
        let val_bytes = &line[colon + 1..];
        if !is_token_bytes(name_bytes)
            || val_bytes
                .iter()
                .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return err_resp("400 Bad Request");
        }
        let trimmed_bytes = trim_ows(val_bytes);
        if name_bytes.eq_ignore_ascii_case(b"host") {
            if host_header.is_some() {
                return err_resp("400 Bad Request");
            }
            let Ok(trimmed) = std::str::from_utf8(trimmed_bytes) else {
                return err_resp("400 Bad Request");
            };
            host_header = Some(trimmed);
        } else if name_bytes.eq_ignore_ascii_case(b"content-length") {
            let Ok(trimmed) = std::str::from_utf8(trimmed_bytes) else {
                return err_resp("400 Bad Request");
            };
            // L-4: RFC 9112 §6.3 — reject empty, non-numeric, overflowing, or conflicting Content-Length.
            if trimmed.is_empty() {
                return err_resp("400 Bad Request");
            }
            for item in trimmed.split(',') {
                let item = item.trim_matches([' ', '\t']);
                if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                    return err_resp("400 Bad Request");
                }
                let Ok(parsed) = item.parse::<u64>() else {
                    return err_resp("400 Bad Request");
                };
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return err_resp("400 Bad Request");
                }
                content_length = Some(parsed);
            }
        } else if name_bytes.eq_ignore_ascii_case(b"transfer-encoding") {
            let Ok(trimmed) = std::str::from_utf8(trimmed_bytes) else {
                return err_resp("400 Bad Request");
            };
            // L-4, L9-7 & L10-2: RFC 9110 §5.2 & §5.6.1.2 — combine all Transfer-Encoding field
            // lines as one comma-separated list, tolerating empty elements across lines and
            // validating non-emptiness on the combined result after the header loop.
            saw_transfer_encoding = true;
            for item in trimmed.split(',') {
                let coding = item.trim_matches([' ', '\t']);
                if coding.is_empty() {
                    continue;
                }
                if !is_token(coding) {
                    return err_resp("400 Bad Request");
                }
                transfer_codings.push(coding.to_ascii_lowercase());
            }
        }
    }

    // L-4, L7-4, L8-4 & L10-2: RFC 9112 §6.1 & §6.3 — reject empty combined Transfer-Encoding,
    // HTTP/1.0 Transfer-Encoding, Content-Length + Transfer-Encoding smuggling ambiguity, and any
    // request Transfer-Encoding that does not end with a single final "chunked" coding.
    if saw_transfer_encoding {
        if transfer_codings.is_empty() || version == "HTTP/1.0" || content_length.is_some() {
            return err_resp("400 Bad Request");
        }
        let chunked_count = transfer_codings.iter().filter(|c| *c == "chunked").count();
        if chunked_count != 1 || transfer_codings.last().map(String::as_str) != Some("chunked") {
            return err_resp("400 Bad Request");
        }
    }

    if target.is_empty() || !target.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return err_resp("400 Bad Request");
    }

    // L8-3, L9-5 & L11-1: RFC 9112 §3.2 — enforce mandatory HTTP/1.1 Host presence and general
    // RFC 9110 §7.2 Host syntax before method dispatch (accepting valid non-80 ports such as
    // `CONNECT discord.com:443` with `Host: discord.com:443`, while GET/HEAD still require port 80).
    let parsed_host: Option<HttpHost> = match host_header {
        Some(raw_host) => {
            let Some(hp) = parse_http_host(raw_host) else {
                return err_resp("400 Bad Request");
            };
            Some(hp)
        }
        None if version == "HTTP/1.1" => return err_resp("400 Bad Request"),
        None => None,
    };

    // L-5, L9-6, L10-1, L11-1, L12-1 & L12-2: Validate origin-form, absolute-form, OPTIONS `*`,
    // and CONNECT `host:port` request-target syntax (plus URI/Host consistency with default port
    // 80 equivalence) BEFORE 405 Method Not Allowed.
    let target_parsed: Option<(Option<HttpHost>, String)> = if method == "OPTIONS" && target == "*"
    {
        // L15-2: RFC 9112 §3.3 & RFC 9110 §4.2.1 — an asterisk-form request with a port-only Host
        // (e.g. `:80` or `:`) reconstructs a non-empty authority with an empty host identifier.
        if parsed_host
            .as_ref()
            .is_some_and(|(k, _)| matches!(k, HostKind::EmptyHostWithColon))
        {
            return err_resp("400 Bad Request");
        }
        None
    } else if method == "CONNECT" {
        let Some((norm_h, Some(port))) = parse_http_host(target) else {
            return err_resp("400 Bad Request");
        };
        if port == 0 || matches!(norm_h, HostKind::Empty | HostKind::EmptyHostWithColon) {
            return err_resp("400 Bad Request");
        }
        // L12-1 & L13-1: RFC 9112 §3.2.3 & RFC 9110 §4.2.2 — Host may omit a default HTTP/HTTPS
        // port (80 or 443); explicit conflicting ports or mismatched hosts remain 400.
        if let Some((ref nh, np)) = parsed_host {
            let port_matches = match np {
                Some(hp) => hp == port,
                None => matches!(port, 80 | 443),
            };
            if nh != &norm_h || !port_matches {
                return err_resp("400 Bad Request");
            }
        }
        None
    } else if target.starts_with('/') {
        if !is_valid_origin_form(target)
            || parsed_host
                .as_ref()
                .is_some_and(|(k, _)| matches!(k, HostKind::Empty | HostKind::EmptyHostWithColon))
        {
            return err_resp("400 Bad Request");
        }
        Some((None, target.to_owned()))
    } else if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
        let rest = &target[7..];
        let split_at = rest.find(['/', '?']);
        let (authority, tail) = match split_at {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
            return err_resp("400 Bad Request");
        }
        let Some((norm_auth, auth_port)) = parse_http_host(authority) else {
            return err_resp("400 Bad Request");
        };
        if matches!(norm_auth, HostKind::Empty | HostKind::EmptyHostWithColon) {
            return err_resp("400 Bad Request");
        }
        let path = if tail.is_empty() {
            "/".to_owned()
        } else if tail.starts_with('/') {
            tail.to_owned()
        } else {
            format!("/{tail}")
        };
        if !is_valid_origin_form(&path) {
            return err_resp("400 Bad Request");
        }
        // L13-2: RFC 9112 §3.2.2 requires origin servers receiving absolute-form to ignore the
        // Host authority for routing/allowlist decisions (while Host presence/uniqueness/syntax
        // were still enforced above).
        Some((Some((norm_auth, auth_port)), path))
    } else {
        return err_resp("400 Bad Request");
    };

    if !matches!(method, "GET" | "HEAD") {
        let date = current_date_header();
        return format!(
            "HTTP/1.1 405 Method Not Allowed\r\n{date}Allow: GET, HEAD\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }

    let Some((uri_host, redirect_path)) = target_parsed else {
        return err_resp("400 Bad Request");
    };
    let (host_kind, port) = match (uri_host, parsed_host) {
        (Some(uh), _) => uh,
        (None, Some(nh)) => nh,
        (None, None) => return err_resp("400 Bad Request"),
    };
    if port.is_some_and(|p| p != 80) {
        return err_resp("400 Bad Request");
    }
    let HostKind::Dns(normalized) = host_kind else {
        return err_resp("403 Forbidden");
    };
    if !policy.allows(&normalized) {
        return err_resp("403 Forbidden");
    }

    let date = current_date_header();
    format!(
        "HTTP/1.1 302 Found\r\n{date}Location: https://{normalized}{redirect_path}\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )
}

fn err_resp(status: &str) -> String {
    let date = current_date_header();
    format!("HTTP/1.1 {status}\r\n{date}Connection: close\r\nContent-Length: 0\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_conflict_after_the_bind_window_does_not_disable_http_redirects() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&lines);
        // The shared window has already closed, so only the supervised retry can bind.
        let worker = spawn_supervised(
            addr,
            DomainPolicy::default(),
            Arc::clone(&stop),
            Instant::now(),
            (Duration::from_millis(20), Duration::from_millis(80)),
            Arc::new(move |m: &str| sink.lock().unwrap().push(m.to_owned())),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while lines.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "bind failure was not logged");
            thread::sleep(Duration::from_millis(10));
        }
        drop(holder);
        let mut client = loop {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(150)) {
                Ok(stream) => break stream,
                Err(e) => assert!(Instant::now() < deadline, "HTTP rebind failed: {e}"),
            }
        };
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 302"));
        // CDX-R1-11: Bound HTTP listener must exit on `stop` without an artificial wake connection.
        let stopping = Instant::now();
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
        assert!(stopping.elapsed() < Duration::from_secs(2));
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("Warning: HTTP redirector"));
        assert!(lines[1].contains("recovered"));
    }

    #[test]
    fn coalesced_trailing_body_or_non_utf8_after_headers_does_not_break_redirect() {
        let p = DomainPolicy::default();
        let mut raw = b"GET /app HTTP/1.1\r\nHost: discord.com\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0xffu8; MAX_REQ_BYTES + 128]);
        let resp = build_redirect_response(&raw, p);
        assert!(resp.starts_with("HTTP/1.1 302 Found\r\n"), "{resp}");
        assert!(resp.contains("Location: https://discord.com/app\r\n"));

        // Also test live over TCP when headers + oversized binary trailing chunk arrive together.
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let stop = Arc::new(AtomicBool::new(false));
        let worker = spawn_supervised(
            addr,
            p,
            Arc::clone(&stop),
            Instant::now() + Duration::from_secs(2),
            (Duration::from_millis(20), Duration::from_millis(80)),
            Arc::new(|_| {}),
        )
        .unwrap();
        let connect_deadline = Instant::now() + Duration::from_secs(5);
        let mut client = loop {
            if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(150)) {
                break s;
            }
            assert!(
                Instant::now() < connect_deadline && !worker.is_finished(),
                "HTTP redirector failed to bind"
            );
            thread::sleep(Duration::from_millis(10));
        };
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(&raw).unwrap();
        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 302 Found\r\n"), "{out}");
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
    }

    #[test]
    fn incomplete_requests_and_whitespace_before_colon_are_rejected() {
        let p = DomainPolicy::default();
        for raw in [
            &b"GET / HTTP/1.1\r\nHost: discord.com\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: discord.com",
            b"GET / HTTP/1.1\r\nHost : discord.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost\t: discord.com\r\n\r\n",
            b"GET / HTTP/1.1\r\n Host: discord.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nAccept text/html\r\n\r\n",
        ] {
            let resp = build_redirect_response(raw, p);
            assert!(resp.starts_with("HTTP/1.1 400"), "{raw:?}: {resp}");
        }
        for raw in [
            &b"GET / HTTP/1.1\r\nHost:discord.com\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nhOsT: \tdiscord.com \r\nX-A: b\r\n\r\n",
        ] {
            let resp = build_redirect_response(raw, p);
            assert!(resp.starts_with("HTTP/1.1 302"), "{raw:?}: {resp}");
        }
    }

    #[test]
    fn redirects_allowlisted_get_and_head_with_302() {
        let p = DomainPolicy::default();
        let resp = build_redirect_response(
            b"GET /invite/abc?ref=1 HTTP/1.1\r\nHost: DISCORD.GG:80\r\n\r\n",
            p,
        );
        assert!(resp.starts_with("HTTP/1.1 302 Found\r\n"));
        assert!(resp.contains("Location: https://discord.gg/invite/abc?ref=1\r\n"));
        assert!(resp.contains("Cache-Control: no-store\r\n"));

        let head = build_redirect_response(b"HEAD / HTTP/1.1\r\nHost: discord.com\r\n\r\n", p);
        assert!(head.starts_with("HTTP/1.1 302 Found\r\n"));
    }

    #[test]
    fn rejects_post_non_discord_and_open_redirect_tricks() {
        let p = DomainPolicy::default();
        assert!(
            build_redirect_response(b"POST / HTTP/1.1\r\nHost: discord.com\r\n\r\n", p)
                .starts_with("HTTP/1.1 405")
        );
        assert!(
            build_redirect_response(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", p)
                .starts_with("HTTP/1.1 403")
        );
        assert!(
            build_redirect_response(b"GET //evil.com/x HTTP/1.1\r\nHost: discord.com\r\n\r\n", p)
                .starts_with("HTTP/1.1 400")
        );
        assert!(
            build_redirect_response(
                b"GET /a\r\nX-Inj: 1 HTTP/1.1\r\nHost: discord.com\r\n\r\n",
                p
            )
            .starts_with("HTTP/1.1 400")
        );
    }

    #[test]
    fn graceful_drain_respects_aggregate_deadline_and_covers_oversized_431() {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let stop = Arc::new(AtomicBool::new(false));
        let worker = spawn_supervised(
            addr,
            DomainPolicy::default(),
            Arc::clone(&stop),
            Instant::now() + Duration::from_secs(2),
            (Duration::from_millis(20), Duration::from_millis(80)),
            Arc::new(|_| {}),
        )
        .unwrap();

        let connect = || {
            let connect_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(150)) {
                    return s;
                }
                assert!(
                    Instant::now() < connect_deadline && !worker.is_finished(),
                    "HTTP redirector failed to bind for drain test"
                );
                thread::sleep(Duration::from_millis(10));
            }
        };

        // CDX-R2-5: Slow-drip trailing bytes after a valid request must NOT hold the worker
        // beyond the aggregate drain deadline.
        let mut drip = connect();
        drip.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        drip.write_all(b"GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        drip.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 302 Found\r\n"), "{resp}");
        let start = Instant::now();
        let mut closed = false;
        for _ in 0..40 {
            if drip.write_all(b"x").is_err() {
                closed = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            closed && start.elapsed() < Duration::from_millis(500),
            "drain stayed open too long: closed={closed} elapsed={:?}",
            start.elapsed()
        );

        // CDX-R2-12: Oversized headers with extra queued bytes must still deliver 431 cleanly.
        let mut big = connect();
        big.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut req = b"GET / HTTP/1.1\r\nHost: discord.com\r\nX-Pad: ".to_vec();
        req.extend(std::iter::repeat_n(b'a', MAX_REQ_BYTES + 2048));
        req.extend_from_slice(b"\r\n\r\n");
        let _ = big.write_all(&req);
        let mut err_out = String::new();
        big.read_to_string(&mut err_out).unwrap();
        assert!(
            err_out.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "{err_out}"
        );

        stop.store(true, Ordering::Release);
        worker.join().unwrap();
    }

    #[test]
    fn partial_http_request_exits_promptly_on_shutdown() {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let stop = Arc::new(AtomicBool::new(false));
        let worker = spawn_supervised(
            addr,
            DomainPolicy::default(),
            Arc::clone(&stop),
            Instant::now() + Duration::from_secs(2),
            (Duration::from_millis(20), Duration::from_millis(80)),
            Arc::new(|_| {}),
        )
        .unwrap();
        let connect_deadline = Instant::now() + Duration::from_secs(5);
        let mut client = loop {
            if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(150)) {
                break s;
            }
            assert!(
                Instant::now() < connect_deadline && !worker.is_finished(),
                "HTTP redirector failed to bind"
            );
            thread::sleep(Duration::from_millis(10));
        };
        client.write_all(b"GET / HTTP/1.1\r\nHost: dis").unwrap();
        thread::sleep(Duration::from_millis(50));
        let stopping = Instant::now();
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
        assert!(
            stopping.elapsed() < Duration::from_secs(2),
            "HTTP shutdown stalled on partial request: {:?}",
            stopping.elapsed()
        );
        // R5-5: Verify the tracked HTTP worker closed the accepted socket before dropping peer
        // (Windows SO_EXCLUSIVEADDRUSE port reuse can lag behind socket closure while an unclosed
        // peer keeps TCP teardown in flight).
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut probe_buf = [0u8; 1];
        match client.read(&mut probe_buf) {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("HTTP redirector did not close partial client socket: {other:?}"),
        }
        drop(client);
    }

    #[test]
    fn half_closed_http_request_receives_full_response() {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let stop = Arc::new(AtomicBool::new(false));
        let worker = spawn_supervised(
            addr,
            DomainPolicy::default(),
            Arc::clone(&stop),
            Instant::now() + Duration::from_secs(2),
            (Duration::from_millis(20), Duration::from_millis(80)),
            Arc::new(|_| {}),
        )
        .unwrap();
        let connect = || {
            let connect_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(150)) {
                    break s;
                }
                assert!(
                    Instant::now() < connect_deadline && !worker.is_finished(),
                    "HTTP redirector failed to bind for half-close test"
                );
                thread::sleep(Duration::from_millis(10));
            }
        };

        // R5-2: Client sends a complete allowed GET and immediately half-closes its write side
        // (Shutdown::Write) so Winsock WSAPoll sees POLLWRNORM | POLLHUP while writing 302.
        let mut c1 = connect();
        c1.write_all(b"GET /channels/@me HTTP/1.1\r\nHost: discord.com\r\n\r\n")
            .unwrap();
        c1.shutdown(Shutdown::Write).unwrap();
        let mut out1 = String::new();
        c1.read_to_string(&mut out1).unwrap();
        assert!(out1.starts_with("HTTP/1.1 302 Found\r\n"), "{out1}");
        assert!(
            out1.contains("Location: https://discord.com/channels/@me\r\n"),
            "{out1}"
        );

        // Same half-close behavior for a 405 error response.
        let mut c2 = connect();
        c2.write_all(b"POST /api HTTP/1.1\r\nHost: discord.com\r\n\r\n")
            .unwrap();
        c2.shutdown(Shutdown::Write).unwrap();
        let mut out2 = String::new();
        c2.read_to_string(&mut out2).unwrap();
        assert!(
            out2.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{out2}"
        );

        stop.store(true, Ordering::Release);
        worker.join().unwrap();
    }

    #[test]
    fn validates_http_framing_and_accepts_absolute_form_requests() {
        let p = DomainPolicy::default();
        // L-5: Valid absolute-form HTTP requests redirect to HTTPS.
        for (raw, expected_loc) in [
            (
                &b"GET http://discord.gg/invite/example HTTP/1.1\r\nHost: discord.gg\r\n\r\n"[..],
                "Location: https://discord.gg/invite/example\r\n",
            ),
            (
                b"GET http://DISCORD.COM:80 HTTP/1.1\r\nHost: discord.com:80\r\n\r\n",
                "Location: https://discord.com/\r\n",
            ),
            (
                b"GET http://discord.com?ref=1 HTTP/1.1\r\nHost: discord.com\r\n\r\n",
                "Location: https://discord.com/?ref=1\r\n",
            ),
            (
                b"GET http://discord.com/x HTTP/1.0\r\n\r\n",
                "Location: https://discord.com/x\r\n",
            ),
            // Valid Content-Length and Transfer-Encoding remain accepted.
            (
                b"GET / HTTP/1.1\r\nHost: discord.com\r\nContent-Length: 0\r\n\r\n",
                "Location: https://discord.com/\r\n",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                "Location: https://discord.com/\r\n",
            ),
            // L9-5 & L9-7: Leading-zero port 80, empty port `:`, valid `%XX`, and empty TE list elements.
            (
                b"GET /invite/a%20b HTTP/1.1\r\nHost: discord.com:080\r\n\r\n",
                "Location: https://discord.com/invite/a%20b\r\n",
            ),
            (
                b"GET http://discord.com:080/x HTTP/1.1\r\nHost: discord.com:\r\n\r\n",
                "Location: https://discord.com/x\r\n",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: gzip, , chunked\r\n\r\n",
                "Location: https://discord.com/\r\n",
            ),
            // L10-2: Empty Transfer-Encoding field line combined with a subsequent valid line.
            (
                b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: ,\r\nTransfer-Encoding: chunked\r\n\r\n",
                "Location: https://discord.com/\r\n",
            ),
            // L11-3: Unrelated header value carrying permitted RFC 9110 §5.5 obs-text (0x80..=0xff).
            (
                b"GET / HTTP/1.1\r\nHost: discord.com\r\nX-Test: \xff\r\n\r\n",
                "Location: https://discord.com/\r\n",
            ),
        ] {
            let resp = build_redirect_response(raw, p);
            assert!(
                resp.starts_with("HTTP/1.1 302 Found\r\n"),
                "{raw:?}: {resp}"
            );
            assert!(resp.contains("\r\nDate: ") && resp.contains(" GMT\r\n"), "{resp}");
            assert!(resp.contains(expected_loc), "{raw:?}: {resp}");
        }

        // Disallowed absolute-form hosts (including L13-2 absolute-form URI taking precedence over
        // an allowlisted Host header per RFC 9112 §3.2.2) must return 403.
        for forbidden in [
            &b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
            b"GET http://[::1]/ HTTP/1.1\r\nHost: discord.com\r\n\r\n",
        ] {
            assert!(
                build_redirect_response(forbidden, p).starts_with("HTTP/1.1 403"),
                "{forbidden:?}"
            );
        }
        // L13-2 & L14-2: Absolute-form URI authority overrides Host when allowlisted, including
        // when Host carries a syntactically valid RFC 3986 IPvFuture, reg-name, or empty Host.
        for abs_req in [
            &b"GET http://discord.gg/a HTTP/1.1\r\nHost: discord.com\r\n\r\n"[..],
            b"GET http://discord.gg/a HTTP/1.1\r\nHost: [v1.a]\r\n\r\n",
            b"GET http://discord.gg/a HTTP/1.1\r\nHost: [V1A.foo:bar]\r\n\r\n",
            b"GET http://discord.gg/a HTTP/1.1\r\nHost: a~b\r\n\r\n",
            b"GET http://discord.gg/a HTTP/1.1\r\nHost: \r\n\r\n",
            b"GET http://discord.gg/a HTTP/1.1\r\nHost: :80\r\n\r\n",
        ] {
            let abs_override = build_redirect_response(abs_req, p);
            assert!(
                abs_override.starts_with("HTTP/1.1 302 Found\r\n"),
                "{abs_req:?}: {abs_override}"
            );
            assert!(
                abs_override.contains("Location: https://discord.gg/a\r\n"),
                "{abs_req:?}: {abs_override}"
            );
        }

        // L-4 & L-5: Invalid framing, missing/invalid Host, userinfo, non-80 port, and bad schemes -> 400.
        for bad in [
            &b"GET / HTTP/1.1\r\nHost: discord.com\r\nContent-Length: invalid\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nContent-Length: 5, 6\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            b"GET http://discord.com/a HTTP/1.1\r\n\r\n",
            b"GET http://user@discord.com/a HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"GET http://discord.com:8080/a HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"GET https://discord.com/a HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"GET http://discord.com//evil.com HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            // L7-4, L8-3 & L8-4: Malformed framing, HTTP/1.0 Transfer-Encoding, and missing or
            // syntactically invalid HTTP/1.1 Host must return 400 even on unsupported methods.
            b"POST / HTTP/1.1\r\nHost: discord.com\r\nContent-Length: invalid\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            b"P@ST / HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"POST / HTTP/1.1\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: bad host\r\n\r\n",
            b"POST / HTTP/1.0\r\nHost: bad host\r\n\r\n",
            b"GET / HTTP/1.0\r\nHost: discord.com\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.0\r\nHost: discord.com\r\nTransfer-Encoding: chunked\r\n\r\n",
            // L9-6, L9-7 & L10-1: Malformed percent-encoding (including absolute-form POST),
            // origin-form fragment `#`, empty combined TE list.
            b"GET /invite/%ZZ HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"GET /invite/%2 HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"GET /invite/abc#frag HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"GET http://discord.com/invite/%ZZ HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"POST http://discord.com/invite/%ZZ HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: , , \r\n\r\n",
            // L14-2: Invalid IPvFuture literals, bad pct-encoding in reg-name, and empty Host on
            // origin-form (RFC 9110 §4.2.1) or CONNECT must return 400.
            b"GET / HTTP/1.1\r\nHost: [v.a]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [v1.]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [vG.a]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a%ZZb\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: \r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: \r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: :80\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: :\r\n\r\n",
            b"CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n",
            b"GET http://:80/a HTTP/1.1\r\nHost: discord.com\r\n\r\n",
        ] {
            let resp = build_redirect_response(bad, p);
            assert!(resp.starts_with("HTTP/1.1 400"), "{bad:?}: {resp}");
            assert!(resp.contains("\r\nDate: ") && resp.contains(" GMT\r\n"), "{resp}");
        }

        // L10-3 & L11-2: Oversized request-target receives 414 URI Too Long (including headerless
        // HTTP/1.0 boundary where line length < MAX_REQ_BYTES), while an oversized method token
        // receives 501 Not Implemented per RFC 9112 §3.
        let mut long_uri = b"GET /".to_vec();
        long_uri.extend(std::iter::repeat_n(b'a', MAX_REQ_BYTES + 1));
        long_uri.extend_from_slice(b" HTTP/1.1\r\nHost: discord.com\r\n\r\n");
        let resp_414 = build_redirect_response(&long_uri, p);
        assert!(
            resp_414.starts_with("HTTP/1.1 414 URI Too Long\r\n"),
            "{resp_414}"
        );
        assert!(resp_414.contains("\r\nDate: ") && resp_414.contains(" GMT\r\n"));

        let headerless_long = format!("GET /{} HTTP/1.0\r\n\r\n", "a".repeat(4081));
        assert!(
            build_redirect_response(headerless_long.as_bytes(), p)
                .starts_with("HTTP/1.1 414 URI Too Long\r\n")
        );

        let long_method = format!(
            "{} / HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            "A".repeat(4090)
        );
        let resp_501 = build_redirect_response(long_method.as_bytes(), p);
        assert!(
            resp_501.starts_with("HTTP/1.1 501 Not Implemented\r\n"),
            "{resp_501}"
        );
        assert!(resp_501.contains("\r\nDate: ") && resp_501.contains(" GMT\r\n"));

        // L12-3: An oversized invalid HTTP version with zero headers returns 400, not 431.
        let bad_long_ver = format!("GET / HTTP/1.{}\r\n\r\n", "1".repeat(4096));
        assert!(
            build_redirect_response(bad_long_ver.as_bytes(), p)
                .starts_with("HTTP/1.1 400 Bad Request\r\n")
        );

        // L10-4: Verify IMF-fixdate formatting on reference UTC timestamps (RFC 9110 §5.6.7 & leap day).
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            format_http_date(784_111_777),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(
            format_http_date(1_709_251_199),
            "Thu, 29 Feb 2024 23:59:59 GMT"
        );

        // L11-1, L12-1, L12-2, L13-1 & L13-2: Valid unsupported methods (HTTP/1.0 POST, POST `:080`,
        // POST absolute-form with different Host, OPTIONS *, OPTIONS * with bracketed IPv6 Host,
        // CONNECT :443/:80 with matching or omitted default Host port) return 405 + Date, while
        // explicitly conflicting CONNECT authority/Host ports return 400.
        for valid_unsupported in [
            &b"POST / HTTP/1.0\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nHost: discord.com:080\r\n\r\n",
            b"POST http://discord.gg/a HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: [::1]\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: [v1.a]\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: \r\n\r\n",
            b"CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com:443\r\n\r\n",
            b"CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"CONNECT discord.com:80 HTTP/1.1\r\nHost: discord.com\r\n\r\n",
            b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
            b"CONNECT [v1.a]:443 HTTP/1.1\r\nHost: [V1.A]:443\r\n\r\n",
        ] {
            let r405 = build_redirect_response(valid_unsupported, p);
            assert!(r405.starts_with("HTTP/1.1 405"), "{r405}");
            assert!(
                r405.contains("\r\nDate: ") && r405.contains(" GMT\r\n"),
                "{r405}"
            );
        }
        assert!(
            build_redirect_response(
                b"CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com:80\r\n\r\n",
                p
            )
            .starts_with("HTTP/1.1 400")
        );
        // Valid IPv6, IPvFuture, IPv4, and non-DNS reg-name Hosts on GET are syntactically valid
        // (not allowlisted -> 403).
        for non_allowlisted_host in [
            &b"GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: [v1.a]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a~b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: %64iscord.com\r\n\r\n",
        ] {
            assert!(
                build_redirect_response(non_allowlisted_host, p).starts_with("HTTP/1.1 403"),
                "{non_allowlisted_host:?}"
            );
        }
    }
}
