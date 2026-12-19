//! Pure-Rust, zero-unsafe TLS ClientHello parser and record-layer reframer.
//! Never decrypts or modifies handshake payload bytes — only splits TLS Plaintext
//! record framing (RFC 5246 / RFC 8446 §5.1) while preserving all trailing bytes.

use crate::config::normalize_sni_hostname;
use crate::win32::{POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, poll_stream};
use std::collections::BTreeSet;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
pub const MAX_REASSEMBLED_HANDSHAKE: usize = 65_536;
pub const CLIENT_HELLO_DEADLINE: Duration = Duration::from_secs(10);

const MAX_CLIENT_HELLO_RECORDS: usize = 2048;
pub(crate) const PROBE_SESSION_ID: [u8; 32] = [0x11; 32];
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const SNI_HOST_NAME: u8 = 0x00;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SplitMode {
    /// Split the ClientHello handshake into two TLS Plaintext records in the middle
    /// of the SNI hostname and write them in one combined TCP write.
    #[default]
    MidSni,
    /// Same mid-SNI 2-record split, sent as two separate TCP writes with a short gap.
    TwoWrites,
    /// Split as a 1-byte first TLS record followed by the remaining handshake bytes.
    FirstByte,
    /// Split into up to three TLS records (before SNI, mid-SNI, after mid-SNI).
    MultiRecord,
}

impl SplitMode {
    /// In priority order when observed latencies tie.
    pub const ALL: [Self; 4] = [
        Self::MidSni,
        Self::TwoWrites,
        Self::FirstByte,
        Self::MultiRecord,
    ];

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "mid-sni" => Ok(Self::MidSni),
            "two-writes" => Ok(Self::TwoWrites),
            "first-byte" => Ok(Self::FirstByte),
            "multi-record" => Ok(Self::MultiRecord),
            _ => Err(format!(
                "invalid split mode '{s}'; expected mid-sni, two-writes, first-byte, or multi-record"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MidSni => "mid-sni",
            Self::TwoWrites => "two-writes",
            Self::FirstByte => "first-byte",
            Self::MultiRecord => "multi-record",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloFrame {
    /// TLS Plaintext record protocol version copied verbatim from the client (e.g. [0x03, 0x01]).
    pub record_version: [u8; 2],
    /// Complete ClientHello handshake message (`0x01` + 3-byte length + body).
    pub handshake: Vec<u8>,
    /// Any trailing bytes received after the ClientHello handshake (e.g. CCS, 0-RTT early data).
    pub trailing: Vec<u8>,
    /// Normalized lowercase SNI hostname (trailing dot stripped).
    pub sni: String,
    /// Byte offset of the raw SNI hostname inside `handshake`.
    pub sni_offset: usize,
    /// Byte length of the raw SNI hostname inside `handshake`.
    pub sni_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub sni: String,
    pub sni_offset: usize,
    pub sni_len: usize,
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg)
}

fn valid_record_version(ver: [u8; 2]) -> bool {
    ver[0] == 0x03 && matches!(ver[1], 0x01..=0x03)
}

fn read_more_within<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    deadline: Instant,
    max_total: usize,
) -> io::Result<usize> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            ErrorKind::TimedOut,
            "ClientHello read deadline exceeded",
        ));
    }
    let remaining_cap = max_total.saturating_sub(buf.len());
    if remaining_cap == 0 {
        return Err(invalid("ClientHello exceeds maximum allowed buffer size"));
    }
    let mut tmp = [0u8; 4096];
    let to_read = tmp.len().min(remaining_cap);
    match reader.read(&mut tmp[..to_read]) {
        Ok(0) => Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "EOF before complete ClientHello",
        )),
        Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            Ok(n)
        }
        Err(e) if e.kind() == ErrorKind::Interrupted => Ok(0),
        Err(e) => Err(e),
    }
}

/// Bound the whole read, even when the peer sends one byte at a time.
pub(crate) fn deadline_reader(stream: &mut TcpStream, deadline: Instant) -> impl Read + '_ {
    struct DeadlineStream<'a> {
        inner: &'a mut TcpStream,
        deadline: Instant,
    }
    impl Read for DeadlineStream<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "TLS read deadline exceeded",
                ));
            }
            self.inner.set_read_timeout(Some(remaining))?;
            self.inner.read(buf)
        }
    }
    DeadlineStream {
        inner: stream,
        deadline,
    }
}

pub fn read_client_hello_stream(stream: &mut TcpStream) -> io::Result<ClientHelloFrame> {
    let deadline = Instant::now() + CLIENT_HELLO_DEADLINE;
    read_client_hello_with_deadline(&mut deadline_reader(stream, deadline), deadline)
}

/// R4-8: Non-blocking, cancellation-aware ClientHello reader so a client that sends only a
/// partial TLS record header cannot hold a worker past forwarder shutdown (and never leaves
/// a blocking Winsock socket in an indeterminate post-timeout state).
pub(crate) fn read_client_hello_stream_stop(
    stream: &mut TcpStream,
    stop: &AtomicBool,
) -> io::Result<ClientHelloFrame> {
    struct PollReader<'a> {
        inner: &'a mut TcpStream,
        deadline: Instant,
        stop: &'a AtomicBool,
    }
    impl Read for PollReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                if self.stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        ErrorKind::ConnectionAborted,
                        "forwarder stopped",
                    ));
                }
                let Some(rem) = self.deadline.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "TLS read deadline exceeded",
                    ));
                };
                if rem.is_zero() {
                    return Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "TLS read deadline exceeded",
                    ));
                }
                let slice_ms = rem.min(Duration::from_millis(100)).as_millis().max(1) as i32;
                let rev = match poll_stream(self.inner, POLLRDNORM, slice_ms) {
                    Ok(r) => r,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if self.stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        ErrorKind::ConnectionAborted,
                        "forwarder stopped",
                    ));
                }
                if rev & POLLNVAL != 0 {
                    return Err(io::Error::other("invalid socket during ClientHello read"));
                }
                if rev & (POLLRDNORM | POLLHUP | POLLERR) == 0 {
                    continue;
                }
                match self.inner.read(buf) {
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        continue;
                    }
                    other => return other,
                }
            }
        }
    }
    let deadline = Instant::now() + CLIENT_HELLO_DEADLINE;
    stream.set_nonblocking(true)?;
    let res = read_client_hello_with_deadline(
        &mut PollReader {
            inner: stream,
            deadline,
            stop,
        },
        deadline,
    );
    let restore = stream.set_nonblocking(false);
    match (res, restore) {
        (Ok(frame), Ok(())) => Ok(frame),
        (Ok(_), Err(e)) => Err(e),
        (Err(e), _) => Err(e),
    }
}

/// Read a complete TLS ClientHello from `reader`, handling arbitrary TCP fragmentation,
/// already-split incoming handshake records, and trailing post-ClientHello records (CCS/0-RTT).
pub fn read_client_hello<R: Read>(reader: &mut R) -> io::Result<ClientHelloFrame> {
    read_client_hello_with_deadline(reader, Instant::now() + CLIENT_HELLO_DEADLINE)
}

pub fn read_client_hello_with_deadline<R: Read>(
    reader: &mut R,
    deadline: Instant,
) -> io::Result<ClientHelloFrame> {
    let mut raw = Vec::with_capacity(2048);
    let max_raw = MAX_TLS_RECORD_PAYLOAD + 5 + 4096;

    // Ensure we have at least the first 5-byte TLS record header.
    while raw.len() < 5 {
        read_more_within(reader, &mut raw, deadline, max_raw)?;
    }

    if raw[0] != CONTENT_TYPE_HANDSHAKE {
        return Err(invalid("expected TLS handshake record (0x16)"));
    }
    let record_version = [raw[1], raw[2]];
    if !valid_record_version(record_version) {
        return Err(invalid("unsupported TLS record version"));
    }

    let mut handshake = Vec::with_capacity(2048);
    let mut records = 0usize;
    let mut expected_total_hs: Option<usize> = None;

    loop {
        records += 1;
        if records > MAX_CLIENT_HELLO_RECORDS {
            return Err(invalid("too many ClientHello records"));
        }
        while raw.len() < 5 {
            read_more_within(reader, &mut raw, deadline, max_raw)?;
        }
        let rec_type = raw[0];
        let rec_ver = [raw[1], raw[2]];
        let rec_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;

        if rec_type != CONTENT_TYPE_HANDSHAKE {
            return Err(invalid(
                "unexpected non-handshake record during ClientHello",
            ));
        }
        if !valid_record_version(rec_ver) {
            return Err(invalid("invalid TLS record version in continuation record"));
        }
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD {
            return Err(invalid("invalid TLS record payload length"));
        }

        let rec_end = 5 + rec_len;
        while raw.len() < rec_end {
            read_more_within(reader, &mut raw, deadline, max_raw)?;
        }

        let payload = &raw[5..rec_end];
        if handshake.len().saturating_add(payload.len()) > MAX_REASSEMBLED_HANDSHAKE {
            return Err(invalid("reassembled ClientHello exceeds 64 KiB limit"));
        }
        handshake.extend_from_slice(payload);
        raw.drain(..rec_end);

        if expected_total_hs.is_none() && handshake.len() >= 4 {
            if handshake[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
                return Err(invalid("first TLS handshake message is not ClientHello"));
            }
            let body_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            let total = 4usize
                .checked_add(body_len)
                .ok_or_else(|| invalid("ClientHello length overflow"))?;
            if total > MAX_REASSEMBLED_HANDSHAKE {
                return Err(invalid("ClientHello handshake exceeds 64 KiB limit"));
            }
            expected_total_hs = Some(total);
        }

        if let Some(total) = expected_total_hs {
            if handshake.len() == total {
                break;
            }
            if handshake.len() > total {
                // Another handshake message piggybacked inside the same TLS record.
                // Re-wrap the extra handshake bytes into a synthetic record before the unread records.
                let extra_hs = handshake.split_off(total);
                let mut trailing = Vec::with_capacity(5 + extra_hs.len() + raw.len());
                push_record(&mut trailing, record_version, &extra_hs);
                trailing.extend_from_slice(&raw);
                let parsed = parse_client_hello(&handshake).map_err(invalid)?;
                return Ok(ClientHelloFrame {
                    record_version,
                    handshake,
                    trailing,
                    sni: parsed.sni,
                    sni_offset: parsed.sni_offset,
                    sni_len: parsed.sni_len,
                });
            }
        }
    }

    let trailing = raw;
    let parsed = parse_client_hello(&handshake).map_err(invalid)?;
    Ok(ClientHelloFrame {
        record_version,
        handshake,
        trailing,
        sni: parsed.sni,
        sni_offset: parsed.sni_offset,
        sni_len: parsed.sni_len,
    })
}

/// Total, panic-free TLS ClientHello parser that validates structure and extracts SNI.
pub fn parse_client_hello(hs: &[u8]) -> Result<ParsedClientHello, &'static str> {
    if hs.len() < 4 {
        return Err("ClientHello shorter than handshake header");
    }
    if hs[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
        return Err("handshake message is not ClientHello");
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() != 4 + body_len {
        return Err("ClientHello handshake length mismatch");
    }

    // Legacy version (2) + Random (32)
    let mut pos = 4usize;
    if pos + 34 > hs.len() {
        return Err("truncated ClientHello version/random");
    }
    if hs[pos] != 0x03 {
        return Err("invalid ClientHello legacy version");
    }
    pos += 34;

    // Session ID (1-byte length, <= 32)
    let sid_len = *hs.get(pos).ok_or("truncated ClientHello session_id len")? as usize;
    if sid_len > 32 {
        return Err("ClientHello session_id exceeds 32 bytes");
    }
    pos = pos
        .checked_add(1 + sid_len)
        .filter(|&p| p <= hs.len())
        .ok_or("truncated ClientHello session_id")?;

    // Cipher suites (2-byte length, even and >= 2)
    let cs_bytes = hs
        .get(pos..pos + 2)
        .ok_or("truncated ClientHello cipher_suites len")?;
    let cs_len = u16::from_be_bytes([cs_bytes[0], cs_bytes[1]]) as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        return Err("invalid ClientHello cipher_suites length");
    }
    pos = pos
        .checked_add(2 + cs_len)
        .filter(|&p| p <= hs.len())
        .ok_or("truncated ClientHello cipher_suites")?;

    // Compression methods (1-byte length, >= 1)
    let comp_len = *hs.get(pos).ok_or("truncated ClientHello compression len")? as usize;
    if comp_len < 1 {
        return Err("empty ClientHello compression_methods");
    }
    pos = pos
        .checked_add(1 + comp_len)
        .filter(|&p| p <= hs.len())
        .ok_or("truncated ClientHello compression_methods")?;

    // Extensions must exist (we require SNI) and fit the remaining handshake bytes exactly.
    let ext_total_bytes = hs
        .get(pos..pos + 2)
        .ok_or("missing ClientHello extensions")?;
    let ext_total_len = u16::from_be_bytes([ext_total_bytes[0], ext_total_bytes[1]]) as usize;
    pos += 2;
    if pos + ext_total_len != hs.len() {
        return Err("ClientHello extensions length does not fit handshake exactly");
    }

    let mut seen_exts = BTreeSet::new();
    let mut sni_result: Option<ParsedClientHello> = None;

    while pos < hs.len() {
        let hdr = hs
            .get(pos..pos + 4)
            .ok_or("truncated TLS extension header")?;
        let ext_type = u16::from_be_bytes([hdr[0], hdr[1]]);
        let ext_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        pos += 4;
        if !seen_exts.insert(ext_type) {
            return Err("duplicate TLS extension type");
        }
        let ext_end = pos
            .checked_add(ext_len)
            .filter(|&e| e <= hs.len())
            .ok_or("truncated TLS extension body")?;

        if ext_type == EXT_SERVER_NAME {
            let sni = parse_sni_extension(hs, pos, ext_end)?;
            sni_result = Some(sni);
        }
        pos = ext_end;
    }

    sni_result.ok_or("ClientHello missing SNI extension")
}

fn parse_sni_extension(
    hs: &[u8],
    ext_start: usize,
    ext_end: usize,
) -> Result<ParsedClientHello, &'static str> {
    if ext_end.saturating_sub(ext_start) < 2 {
        return Err("truncated SNI extension");
    }
    let list_len = u16::from_be_bytes([hs[ext_start], hs[ext_start + 1]]) as usize;
    let mut pos = ext_start + 2;
    if pos + list_len != ext_end {
        return Err("SNI server_name_list length mismatch");
    }
    let mut found: Option<ParsedClientHello> = None;
    while pos < ext_end {
        if pos + 3 > ext_end {
            return Err("truncated SNI entry header");
        }
        let name_type = hs[pos];
        let name_len = u16::from_be_bytes([hs[pos + 1], hs[pos + 2]]) as usize;
        pos += 3;
        let name_end = pos
            .checked_add(name_len)
            .filter(|&e| e <= ext_end)
            .ok_or("truncated SNI hostname")?;
        if name_type == SNI_HOST_NAME {
            if found.is_some() {
                return Err("duplicate host_name entry in SNI");
            }
            let raw_name =
                std::str::from_utf8(&hs[pos..name_end]).map_err(|_| "non-UTF8 SNI hostname")?;
            let normalized = normalize_sni_hostname(raw_name)?;
            found = Some(ParsedClientHello {
                sni: normalized,
                sni_offset: pos,
                sni_len: name_len,
            });
        }
        pos = name_end;
    }
    found.ok_or("SNI extension contains no host_name")
}

fn push_record(out: &mut Vec<u8>, version: [u8; 2], payload: &[u8]) {
    let mut off = 0usize;
    while off < payload.len() {
        let take = (payload.len() - off).min(MAX_TLS_RECORD_PAYLOAD);
        out.push(CONTENT_TYPE_HANDSHAKE);
        out.extend_from_slice(&version);
        out.extend_from_slice(&(take as u16).to_be_bytes());
        out.extend_from_slice(&payload[off..off + take]);
        off += take;
    }
}

/// Reframe `frame.handshake` across multiple RFC-compliant TLS Plaintext records
/// without mutating a single byte of the handshake payload.
/// Returns a sequence of TCP write buffers (1 combined buffer for single-write modes,
/// 2 separate buffers for `SplitMode::TwoWrites`).
pub fn reframe_client_hello(
    frame: &ClientHelloFrame,
    mode: SplitMode,
) -> Result<Vec<Vec<u8>>, &'static str> {
    let hs = &frame.handshake;
    if hs.len() < 2 {
        return Err("ClientHello too short to split");
    }
    if frame.sni_len < 2
        || frame
            .sni_offset
            .checked_add(frame.sni_len)
            .is_none_or(|end| end > hs.len())
    {
        return Err("SNI bounds invalid for splitting");
    }

    let mid_sni = frame.sni_offset + (frame.sni_len / 2).max(1);
    let cuts: Vec<usize> = match mode {
        SplitMode::MidSni | SplitMode::TwoWrites => vec![mid_sni],
        SplitMode::FirstByte => vec![1],
        SplitMode::MultiRecord => {
            let mut c = Vec::with_capacity(2);
            let before = frame.sni_offset.max(1);
            if before < mid_sni {
                c.push(before);
            }
            c.push(mid_sni);
            c
        }
    };

    // Validate strictly increasing non-empty slices.
    let mut prev = 0usize;
    for &cut in &cuts {
        if cut <= prev || cut >= hs.len() {
            return Err("invalid ClientHello split cut point");
        }
        prev = cut;
    }

    let mut record_slices: Vec<&[u8]> = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0usize;
    for cut in cuts {
        record_slices.push(&hs[start..cut]);
        start = cut;
    }
    record_slices.push(&hs[start..]);

    if mode == SplitMode::TwoWrites {
        let mut first = Vec::with_capacity(record_slices[0].len() + 16);
        push_record(&mut first, frame.record_version, record_slices[0]);
        let mut second = Vec::with_capacity(hs.len() + frame.trailing.len() + 32);
        for slice in &record_slices[1..] {
            push_record(&mut second, frame.record_version, slice);
        }
        second.extend_from_slice(&frame.trailing);
        Ok(vec![first, second])
    } else {
        let mut combined = Vec::with_capacity(hs.len() + frame.trailing.len() + 64);
        for slice in &record_slices {
            push_record(&mut combined, frame.record_version, slice);
        }
        combined.extend_from_slice(&frame.trailing);
        Ok(vec![combined])
    }
}

/// R5-4: Reframe and emit split TLS ClientHello chunks via caller-provided write and delay
/// callbacks so the forwarder can use cancellation-aware nonblocking writes and stop-aware
/// inter-chunk delays while keeping exact framing parity with `discordlane probe`.
pub(crate) fn write_split_client_hello_with(
    frame: &ClientHelloFrame,
    mode: SplitMode,
    mut write_chunk: impl FnMut(&[u8]) -> io::Result<()>,
    mut delay: impl FnMut(Duration) -> io::Result<()>,
) -> io::Result<()> {
    let chunks = reframe_client_hello(frame, mode).map_err(invalid)?;
    for (i, chunk) in chunks.iter().enumerate() {
        if i > 0 && mode == SplitMode::TwoWrites {
            delay(Duration::from_millis(15))?;
        }
        write_chunk(chunk)?;
    }
    Ok(())
}

/// Send exactly the same TLS records and inter-write delay in the probe and the forwarder.
pub(crate) fn write_split_client_hello(
    stream: &mut TcpStream,
    frame: &ClientHelloFrame,
    mode: SplitMode,
) -> io::Result<()> {
    write_split_client_hello_with(
        frame,
        mode,
        |chunk| stream.write_all(chunk),
        |dur| {
            std::thread::sleep(dur);
            Ok(())
        },
    )
}

/// Build a synthetic RFC-compliant TLS 1.3 ClientHello (used by `discordlane probe` and tests).
/// L-7 & L7-5: Strictly validates RFC 6066 §3 DNS hostname syntax (no IP literals, embedded NULs,
/// trailing dot, or invalid labels) and checks every `u16` length conversion.
pub fn build_synthetic_client_hello(sni: &str, pad_bytes: usize) -> io::Result<Vec<u8>> {
    let normalized = crate::config::normalize_hostname(sni)
        .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    build_synthetic_client_hello_raw(&normalized, pad_bytes)
}

fn build_synthetic_client_hello_raw(sni: &str, pad_bytes: usize) -> io::Result<Vec<u8>> {
    if sni.is_empty() || sni.len() > 255 || !sni.is_ascii() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid synthetic ClientHello SNI hostname",
        ));
    }
    let name_bytes = sni.as_bytes();
    let name_len = u16::try_from(name_bytes.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "SNI hostname too long"))?;
    let list_len = name_len
        .checked_add(3)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "SNI list length overflow"))?;
    let ext_len = list_len
        .checked_add(2)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "SNI extension length overflow"))?;
    let pad_u16 = u16::try_from(pad_bytes)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "ClientHello padding too large"))?;

    let mut exts = Vec::with_capacity(128usize.saturating_add(pad_bytes));
    // SNI extension (0x0000)
    exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(SNI_HOST_NAME);
    exts.extend_from_slice(&name_len.to_be_bytes());
    exts.extend_from_slice(name_bytes);

    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // supported_groups (0x000a): x25519 (0x001d)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms (0x000d): ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
    exts.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04]);
    // key_share (0x0033): dummy 32-byte x25519 key share
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&[0x09; 32]);

    if pad_bytes > 0 {
        // padding extension (0x0015)
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&pad_u16.to_be_bytes());
        exts.resize(exts.len() + pad_bytes, 0u8);
    }

    let exts_len = u16::try_from(exts.len()).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "ClientHello extensions exceed u16 length",
        )
    })?;

    let mut body = Vec::with_capacity(80 + exts.len());
    // Legacy version TLS 1.2 (0x0303) + 32-byte random
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    // 32-byte legacy session ID
    body.push(32);
    body.extend_from_slice(&PROBE_SESSION_ID);
    // Cipher suites (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256)
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    // Compression methods: null
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&exts);

    let len = body.len();
    if len > 0x00ff_ffff {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "ClientHello body exceeds 24-bit handshake length",
        ));
    }
    let mut hs = Vec::with_capacity(4 + len);
    hs.push(HANDSHAKE_TYPE_CLIENT_HELLO);
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    Ok(hs)
}

pub fn wrap_tls_record(version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 16);
    push_record(&mut out, version, payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct ByteByByte<'a>(&'a [u8]);
    impl Read for ByteByByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.0[0];
            self.0 = &self.0[1..];
            Ok(1)
        }
    }

    fn strip_records_and_reassemble(wire: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut pos = 0;
        let mut hs = Vec::new();
        while pos < wire.len() {
            let rec_type = wire[pos];
            let rec_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            assert!((1..=MAX_TLS_RECORD_PAYLOAD).contains(&rec_len));
            if rec_type != CONTENT_TYPE_HANDSHAKE {
                return (hs, wire[pos..].to_vec());
            }
            hs.extend_from_slice(&wire[pos + 5..pos + 5 + rec_len]);
            pos += 5 + rec_len;
        }
        (hs, Vec::new())
    }

    #[test]
    fn golden_invariant_all_modes_and_pq_size() {
        for pad in [0usize, 1450usize] {
            let hs = build_synthetic_client_hello_raw("DISCORD.COM.", pad).unwrap();
            let wire = wrap_tls_record([0x03, 0x01], &hs);
            let frame = read_client_hello(&mut ByteByByte(&wire)).unwrap();
            assert_eq!(frame.sni, "discord.com");
            assert_eq!(frame.handshake, hs);

            for mode in [
                SplitMode::MidSni,
                SplitMode::TwoWrites,
                SplitMode::FirstByte,
                SplitMode::MultiRecord,
            ] {
                let chunks = reframe_client_hello(&frame, mode).unwrap();
                if mode == SplitMode::TwoWrites {
                    assert_eq!(chunks.len(), 2);
                } else {
                    assert_eq!(chunks.len(), 1);
                }
                let joined: Vec<u8> = chunks.into_iter().flatten().collect();
                let (reassembled, trailing) = strip_records_and_reassemble(&joined);
                assert_eq!(reassembled, hs, "mode={mode:?} pad={pad}");
                assert!(trailing.is_empty());
            }
        }
    }

    #[test]
    fn handles_already_split_and_trailing_ccs_and_early_data() {
        let hs = build_synthetic_client_hello("gateway.discord.gg", 200).unwrap();
        let mut wire = Vec::new();
        push_record(&mut wire, [0x03, 0x01], &hs[..40]);
        push_record(&mut wire, [0x03, 0x01], &hs[40..]);
        let ccs_and_0rtt = vec![
            0x14, 0x03, 0x03, 0x00, 0x01, 0x01, // ChangeCipherSpec
            0x17, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef, // 0-RTT early data
        ];
        wire.extend_from_slice(&ccs_and_0rtt);

        let frame = read_client_hello(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(frame.sni, "gateway.discord.gg");
        assert_eq!(frame.trailing, ccs_and_0rtt);

        let chunks = reframe_client_hello(&frame, SplitMode::MidSni).unwrap();
        let (reassembled, trailing) = strip_records_and_reassemble(&chunks[0]);
        assert_eq!(reassembled, hs);
        assert_eq!(trailing, ccs_and_0rtt);
    }

    #[test]
    fn handles_exact_max_record_payload_16384() {
        let base = build_synthetic_client_hello("discord.com", 0).unwrap();
        // Padding extension adds 4 + pad bytes.
        let pad = MAX_TLS_RECORD_PAYLOAD - base.len() - 4;
        let hs = build_synthetic_client_hello("discord.com", pad).unwrap();
        assert_eq!(hs.len(), MAX_TLS_RECORD_PAYLOAD);
        let wire = wrap_tls_record([0x03, 0x01], &hs);
        let frame = read_client_hello(&mut Cursor::new(&wire)).unwrap();
        let chunks = reframe_client_hello(&frame, SplitMode::MidSni).unwrap();
        let (reassembled, _) = strip_records_and_reassemble(&chunks[0]);
        assert_eq!(reassembled, hs);
    }

    #[test]
    fn parser_never_panics_on_every_truncation_and_malformed_inputs() {
        let hs = build_synthetic_client_hello("discord.com", 0).unwrap();
        for cut in 0..hs.len() {
            assert!(parse_client_hello(&hs[..cut]).is_err(), "cut={cut}");
        }
        // session_id = 33 must fail
        let mut bad_sid = hs.clone();
        bad_sid[38] = 33;
        assert!(parse_client_hello(&bad_sid).is_err());

        // bare IP SNI must fail in parser (constructed via internal raw wire builder)
        let ip_hs = build_synthetic_client_hello_raw("162.159.135.232", 0).unwrap();
        assert!(parse_client_hello(&ip_hs).is_err());

        // duplicate extension type must fail
        let mut dup = build_synthetic_client_hello("discord.com", 0).unwrap();
        // Append another supported_versions extension (0x002b) and patch lengths
        let extra = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
        // Locate extensions_length field: 4 + 2 + 32 + 1 + 32 + 2 + 6 + 1 + 1 = 81
        let ext_len_off = 81;
        let old_ext_len = u16::from_be_bytes([dup[ext_len_off], dup[ext_len_off + 1]]) as usize;
        let new_ext_len = (old_ext_len + extra.len()) as u16;
        dup[ext_len_off..ext_len_off + 2].copy_from_slice(&new_ext_len.to_be_bytes());
        dup.extend_from_slice(&extra);
        let body_len = dup.len() - 4;
        dup[1] = ((body_len >> 16) & 0xff) as u8;
        dup[2] = ((body_len >> 8) & 0xff) as u8;
        dup[3] = (body_len & 0xff) as u8;
        assert!(parse_client_hello(&dup).is_err());
    }

    #[test]
    fn all_record_and_handshake_boundaries_reassemble_in_all_modes() {
        let base = build_synthetic_client_hello("discord.com", 0)
            .unwrap()
            .len();
        for len in [16383, 16384, 16385, 65535, 65536] {
            let hs = build_synthetic_client_hello("discord.com", len - base - 4).unwrap();
            assert_eq!(hs.len(), len);
            for width in [64, 16384] {
                let mut raw = Vec::new();
                for part in hs.chunks(width) {
                    push_record(&mut raw, [3, 1], part);
                }
                let frame = read_client_hello(&mut Cursor::new(raw)).unwrap();
                assert_eq!(frame.handshake, hs);
                for mode in SplitMode::ALL {
                    let bytes = reframe_client_hello(&frame, mode).unwrap().concat();
                    assert_eq!(strip_records_and_reassemble(&bytes).0, hs);
                }
            }
        }
    }
    #[test]
    fn record_cap_is_independent_of_byte_cap() {
        let hs = build_synthetic_client_hello("discord.com", 4096).unwrap();
        let mut wire = Vec::new();
        for b in hs.chunks(1) {
            push_record(&mut wire, [3, 3], b);
        }
        assert!(
            read_client_hello(&mut Cursor::new(wire))
                .unwrap_err()
                .to_string()
                .contains("too many")
        );
        let base = build_synthetic_client_hello("discord.com", 0)
            .unwrap()
            .len();
        let big = build_synthetic_client_hello("discord.com", 65537 - base - 4).unwrap();
        assert!(read_client_hello(&mut Cursor::new(wrap_tls_record([3, 3], &big))).is_err());
    }

    #[test]
    fn two_writes_cancellation_aborts_before_second_chunk() {
        let hs = build_synthetic_client_hello("discord.com", 0).unwrap();
        let wire = wrap_tls_record([3, 1], &hs);
        let frame = read_client_hello(&mut Cursor::new(wire)).unwrap();
        let mut written = 0usize;
        let mut delayed = None;
        let err = write_split_client_hello_with(
            &frame,
            SplitMode::TwoWrites,
            |_chunk| {
                written += 1;
                Ok(())
            },
            |dur| {
                delayed = Some(dur);
                Err(io::Error::new(io::ErrorKind::Interrupted, "stopped"))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(delayed, Some(Duration::from_millis(15)));
        assert_eq!(written, 1);
    }

    #[test]
    fn synthetic_client_hello_rejects_overflow_and_invalid_sni_without_panicking() {
        let huge_sni = "a".repeat(65_531);
        for res in [
            build_synthetic_client_hello("", 0),
            build_synthetic_client_hello(&huge_sni, 0),
            build_synthetic_client_hello("d\u{00fc}nya.com", 0),
            build_synthetic_client_hello("162.159.135.232", 0),
            build_synthetic_client_hello("bad\0host.com", 0),
            build_synthetic_client_hello("discord.com.", 0),
            build_synthetic_client_hello("-bad.com", 0),
            build_synthetic_client_hello("a..b.com", 0),
            build_synthetic_client_hello("discord.com", 65_445),
            build_synthetic_client_hello("discord.com", usize::MAX),
        ] {
            assert_eq!(res.unwrap_err().kind(), ErrorKind::InvalidInput);
        }
    }
}
