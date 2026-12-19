//! Bounded, zero-MITM loopback SNI-inspecting TLS record-split forwarder.
//! Never decrypts TLS traffic and never queries Windows OS DNS for allowed hosts.

use crate::config::DomainPolicy;
use crate::doh::SharedResolver;
use crate::tls::{
    CLIENT_HELLO_DEADLINE, SplitMode, read_client_hello_stream_stop, write_split_client_hello_with,
};
use crate::win32::{
    POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, POLLWRNORM, bind_exclusive_tcp, connect_tcp_deadline,
    enable_tcp_keepalive, poll_listener, poll_sockets, poll_stream,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_ACTIVE_CONNS: usize = 512;
/// 1 MiB stack for threads that invoke WinHTTP/Schannel certificate validation (H8).
const WORKER_STACK_BYTES: usize = 1024 * 1024;
/// 256 KiB stack for pure socket relay threads.
const RELAY_STACK_BYTES: usize = 256 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
const KEEPALIVE_IDLE_MS: u32 = 60_000;
const KEEPALIVE_INTERVAL_MS: u32 = 10_000;
const MAX_UPSTREAM_IPS: usize = 3;
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// L-14: Delay before reopening or rotating the log file again after a failure.
const LOG_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// H1: Retry exclusive bind on TIME_WAIT (WSAEADDRINUSE 10048) up to 4 minutes.
pub(crate) const BIND_RETRY_WINDOW: Duration = Duration::from_secs(240);
const BIND_RETRY_INTERVAL: Duration = Duration::from_secs(2);
const OWNER_INSPECTION_INTERVAL: Duration = Duration::from_secs(10);
/// M-6: First retry delay and cap for optional listeners that missed the bind window.
pub(crate) const LISTENER_RETRY: (Duration, Duration) =
    (Duration::from_secs(5), Duration::from_secs(60));
/// Longest a supervised listener sleeps before checking `stop` again.
const STOP_POLL: Duration = Duration::from_millis(250);

#[derive(Clone, Debug)]
pub struct ForwarderConfig {
    pub http_redirect: bool,
    pub bind_v4: SocketAddr,
    pub bind_v6: Option<SocketAddr>,
    pub policy: DomainPolicy,
    pub split_mode: SplitMode,
    pub upstream_socks5: Option<SocketAddr>,
    pub cache_file: Option<PathBuf>,
    pub log_file: Option<PathBuf>,
    pub prewarm: bool,
}

impl Default for ForwarderConfig {
    fn default() -> Self {
        Self {
            http_redirect: false,
            bind_v4: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 77, 0, 1), 443)),
            bind_v6: None,
            policy: DomainPolicy::default(),
            split_mode: SplitMode::MidSni,
            upstream_socks5: None,
            cache_file: None,
            log_file: None,
            prewarm: true,
        }
    }
}

#[derive(Default)]
pub struct Metrics {
    pub total_conns: AtomicU64,
    pub rejected_conns: AtomicU64,
    pub upstream_errors: AtomicU64,
}

struct LogState {
    file: Option<File>,
    /// L-14: Set after a failed open, rotation or write so a broken log location is not
    /// retried for every line. Lines go to stderr while no handle is open.
    retry_at: Option<Instant>,
}

struct RotatingLogger {
    path: Option<PathBuf>,
    state: Mutex<LogState>,
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// Hard ceiling before truncating in place if an external reader blocks rename indefinitely.
const MAX_LOCKED_LOG_BYTES: u64 = 4 * MAX_LOG_BYTES;

/// Rotates an oversized log or reopens a missing handle. Returns the new handle and whether
/// the rotation or reopen fully succeeded.
fn reopen_log(path: &Path, rotate: bool) -> (Option<File>, bool) {
    if rotate {
        let mut bak = path.as_os_str().to_os_string();
        bak.push(".1");
        // CDX-R1-20: Never delete `.1` before rename succeeds; Windows `fs::rename` atomically
        // replaces an existing destination when the source can be renamed.
        if fs::rename(path, &bak).is_ok() {
            if let Ok(file) = open_append(path) {
                return (Some(file), true);
            }
        } else if fs::metadata(path).is_ok_and(|m| m.len() >= MAX_LOCKED_LOG_BYTES)
            && let Ok(file) = OpenOptions::new().write(true).open(path)
            && file.set_len(0).is_ok()
        {
            // Keep `.1` intact; truncate only once the active log reaches the hard ceiling.
            return (Some(file), true);
        }
    } else if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // L-14 & CDX-R1-20: On transient sharing errors, keep appending and retry rotation later
    // so neither `.1` nor the active log history is destroyed.
    match open_append(path) {
        Ok(file) => (Some(file), !rotate),
        Err(_) => (None, false),
    }
}

impl RotatingLogger {
    fn open(path: Option<&Path>) -> Self {
        let file = path.and_then(|p| {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            open_append(p).ok()
        });
        Self {
            path: path.map(Path::to_owned),
            state: Mutex::new(LogState {
                file,
                retry_at: None,
            }),
        }
    }

    fn log(&self, line: &str) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let formatted = format!("[{ts}] {line}\n");
        let Some(path) = &self.path else {
            let _ = io::stderr().write_all(formatted.as_bytes());
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if state.retry_at.is_none_or(|at| now >= at) {
            let oversized = state
                .file
                .as_ref()
                .is_some_and(|f| f.metadata().is_ok_and(|m| m.len() >= MAX_LOG_BYTES));
            if oversized || state.file.is_none() {
                // Close the handle before renaming the file.
                drop(state.file.take());
                let (file, complete) = reopen_log(path, oversized);
                state.file = file;
                state.retry_at = (!complete).then(|| now + LOG_RETRY_INTERVAL);
            }
        }
        let written = state
            .file
            .as_mut()
            .is_some_and(|f| f.write_all(formatted.as_bytes()).is_ok());
        if !written {
            if state.file.take().is_some() {
                state.retry_at = Some(now + LOG_RETRY_INTERVAL);
            }
            drop(state);
            // L-14: Never drop a line silently while the log file is unavailable.
            let _ = io::stderr().write_all(formatted.as_bytes());
        }
    }
}

struct ConnGuard {
    active: Arc<AtomicUsize>,
}

impl ConnGuard {
    fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut cur = active.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// CDX-R2-4: Tracks active workers so shutdown can wait for every resolver user to release its
/// `Arc<SharedResolver>` (and cache file lock) before `run_forwarder` returns.
struct ActiveWorkers {
    count: Mutex<usize>,
    done: Condvar,
}

impl ActiveWorkers {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            count: Mutex::new(0),
            done: Condvar::new(),
        })
    }

    fn enter(self: &Arc<Self>) -> WorkerGuard {
        *self.count.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        WorkerGuard(Arc::clone(self))
    }

    fn wait_zero(&self) {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            count = self.done.wait(count).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn wait_zero_timeout(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (next, _) = self
                .done
                .wait_timeout(count, rem)
                .unwrap_or_else(|e| e.into_inner());
            count = next;
        }
    }
}

struct WorkerGuard(Arc<ActiveWorkers>);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let mut count = self.0.count.lock().unwrap_or_else(|e| e.into_inner());
        *count -= 1;
        if *count == 0 {
            self.0.done.notify_all();
        }
    }
}

struct SharedState {
    resolver: Mutex<Option<Arc<SharedResolver>>>,
    resolver_users: Arc<ActiveWorkers>,
    conn_workers: Arc<ActiveWorkers>,
    stop: Arc<AtomicBool>,
    policy: DomainPolicy,
    split_mode: SplitMode,
    upstream_socks5: Option<SocketAddr>,
    metrics: Arc<Metrics>,
    active_conns: Arc<AtomicUsize>,
    logger: Arc<RotatingLogger>,
}

pub(crate) fn bind_with_time_wait_retry(
    addr: SocketAddr,
    stop: &AtomicBool,
    deadline: Instant,
    log: impl Fn(&str),
) -> io::Result<TcpListener> {
    let mut logged = false;
    let mut inspection_warning_logged = false;
    let mut next_inspection = Instant::now();
    let finished = || Instant::now() >= deadline || stop.load(Ordering::Acquire);
    let mut initial = true;
    loop {
        if !initial && finished() {
            return Err(io::Error::new(
                if stop.load(Ordering::Acquire) {
                    ErrorKind::Interrupted
                } else {
                    ErrorKind::TimedOut
                },
                format!("{addr}: bind retry window closed"),
            ));
        }
        initial = false;
        let e = match bind_exclusive_tcp(addr) {
            Ok(listener) => {
                if stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(ErrorKind::Interrupted, "forwarder stopped"));
                }
                return Ok(listener);
            }
            Err(e) => e,
        };
        // L-16 & CDX-R1-17: Never start or act on an inspection once the window has closed.
        if finished() {
            return Err(e);
        }
        if Instant::now() >= next_inspection || e.raw_os_error() == Some(10013) {
            // CDX-R2-13: Buffer diagnostic warnings until the post-query deadline check passes so
            // an expired or stopped bind window never emits a misleading retry warning.
            let mut pending_warning: Option<String> = None;
            let diagnostic = crate::windows_service::bind_diagnostic_until_stop(
                addr,
                &e,
                deadline,
                Some(stop),
                |msg| {
                    if !inspection_warning_logged && pending_warning.is_none() {
                        pending_warning = Some(msg.to_owned());
                    }
                },
            );
            next_inspection = Instant::now() + OWNER_INSPECTION_INTERVAL;
            if finished() {
                return Err(e);
            }
            if let Some(msg) = pending_warning {
                log(&msg);
                inspection_warning_logged = true;
            }
            if let Some(diagnostic) = diagnostic {
                return Err(diagnostic);
            }
        }
        if !crate::windows_service::address_in_use(&e) {
            return Err(e);
        }
        if !logged {
            log(&format!(
                "port {addr} busy (likely TIME_WAIT after restart); retrying up to {}s...",
                BIND_RETRY_WINDOW.as_secs()
            ));
            logged = true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || !sleep_unless_stopped(stop, BIND_RETRY_INTERVAL.min(remaining)) {
            return Err(e);
        }
        if finished() {
            return Err(e);
        }
    }
}

/// CDX-R1-11: Poll a non-blocking listener so accept loops wake promptly when `stop` is set.
pub(crate) fn accept_until_stopped(
    listener: &TcpListener,
    stop: &AtomicBool,
    on_error: impl Fn(&io::Error),
) -> Option<TcpStream> {
    let _ = listener.set_nonblocking(true);
    let poll_ms = STOP_POLL.as_millis() as i32;
    loop {
        if stop.load(Ordering::Acquire) {
            return None;
        }
        match poll_listener(listener, poll_ms) {
            Ok(false) => continue,
            Ok(true) => match listener.accept() {
                Ok((stream, _)) => {
                    // Accepted sockets inherit the listener's non-blocking flag on Windows.
                    let _ = stream.set_nonblocking(false);
                    return Some(stream);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    continue;
                }
                Err(e) => {
                    on_error(&e);
                    let _ = sleep_unless_stopped(stop, Duration::from_millis(50));
                }
            },
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                on_error(&e);
                let _ = sleep_unless_stopped(stop, Duration::from_millis(50));
            }
        }
    }
}

/// Sleeps for `total` in short slices. Returns `false` as soon as `stop` is set.
fn sleep_unless_stopped(stop: &AtomicBool, total: Duration) -> bool {
    let end = Instant::now() + total;
    while !stop.load(Ordering::Acquire) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        thread::sleep(left.min(STOP_POLL));
    }
    false
}

/// M-6: Binds an optional listener within the shared startup window, then keeps retrying with
/// bounded exponential backoff (`retry` = first delay, cap) so a transient conflict, such as a
/// WSL2 port reservation after boot, heals without restarting discordlane. Only the first failure and
/// the recovery are logged. `serve` runs the accept loop until `stop` is set.
pub(crate) fn supervise_listener(
    addr: SocketAddr,
    stop: &AtomicBool,
    deadline: Instant,
    retry: (Duration, Duration),
    what: &str,
    log: &dyn Fn(&str),
    serve: impl FnOnce(TcpListener),
) {
    let mut bound = bind_with_time_wait_retry(addr, stop, deadline, log);
    let mut delay = retry.0;
    let mut failed = false;
    let listener = loop {
        match bound {
            Ok(listener) => break listener,
            Err(e) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                if !failed {
                    log(&format!(
                        "Warning: {what} {addr} unavailable ({e}); retrying in the background every {}s at most",
                        retry.1.as_secs()
                    ));
                    failed = true;
                }
                if !sleep_unless_stopped(stop, delay) {
                    return;
                }
                delay = delay.saturating_mul(2).min(retry.1);
                bound = bind_exclusive_tcp(addr);
            }
        }
    };
    if failed {
        log(&format!("{what} {addr} recovered and is listening"));
    }
    serve(listener);
}

pub fn run_forwarder(cfg: ForwarderConfig, stop: Arc<AtomicBool>) -> io::Result<()> {
    if !cfg.bind_v4.is_ipv4() || !cfg.bind_v4.ip().is_loopback() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "bind_v4 must be an IPv4 loopback address",
        ));
    }
    if let Some(v6) = cfg.bind_v6
        && (!v6.is_ipv6() || !v6.ip().is_loopback())
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "bind_v6 must be an IPv6 loopback address",
        ));
    }
    if let Some(socks) = cfg.upstream_socks5
        && !socks.ip().is_loopback()
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "upstream_socks5 must be a loopback address (e.g. local sing-box)",
        ));
    }
    if cfg.http_redirect
        && (cfg.bind_v4.port() == 80 || cfg.bind_v6.is_some_and(|v6| v6.port() == 80))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "TLS bind address cannot use port 80 when http_redirect is enabled",
        ));
    }
    if let (Some(cache), Some(log)) = (cfg.cache_file.as_deref(), cfg.log_file.as_deref())
        && cache_and_log_collide(cache, log)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "cache_file and log_file cannot target the same file or reserved sibling",
        ));
    }

    let logger = Arc::new(RotatingLogger::open(cfg.log_file.as_deref()));
    // L-c & CDX-R1-27: Initialize the direct DoH resolver and cache lock BEFORE binding listeners
    // when forwarding directly, and skip both completely when SOCKS5 handles all domain lookups.
    let resolver = if cfg.upstream_socks5.is_none() {
        let r = SharedResolver::new(cfg.cache_file.as_deref())?;
        if let Some(e) = r.take_cache_error() {
            logger.log(&format!("DoH cache: {e}"));
        }
        Some(r)
    } else {
        None
    };
    let bind_deadline = Instant::now() + BIND_RETRY_WINDOW;
    let metrics = Arc::new(Metrics::default());
    let active_conns = Arc::new(AtomicUsize::new(0));

    let resolver_users = ActiveWorkers::new();
    let conn_workers = ActiveWorkers::new();
    let state = Arc::new(SharedState {
        resolver: Mutex::new(resolver),
        resolver_users: Arc::clone(&resolver_users),
        conn_workers: Arc::clone(&conn_workers),
        stop: Arc::clone(&stop),
        policy: cfg.policy,
        split_mode: cfg.split_mode,
        upstream_socks5: cfg.upstream_socks5,
        metrics,
        active_conns,
        logger: Arc::clone(&logger),
    });

    let mut listener_threads = Vec::new();
    if cfg.http_redirect {
        for addr in [Some(cfg.bind_v4), cfg.bind_v6].into_iter().flatten() {
            let http = SocketAddr::new(addr.ip(), 80);
            // L-14: Task Scheduler discards stderr, so redirector warnings use the log file.
            let sink = Arc::clone(&logger);
            match crate::http_redirect::spawn_until(
                http,
                cfg.policy,
                Arc::clone(&stop),
                bind_deadline,
                Arc::new(move |msg: &str| sink.log(msg)),
            ) {
                Ok(handle) => listener_threads.push(handle),
                Err(e) => logger.log(&format!("HTTP redirector {http}: {e}")),
            }
        }
    }
    // B2 & H7: Bind and retry IPv6 inside its own thread so IPv6 TIME_WAIT or port contention
    // never stalls the IPv4 accept loop. M-6: IPv4 keeps serving while IPv6 retries later.
    if let Some(v6) = cfg.bind_v6 {
        let s6 = Arc::clone(&state);
        let stop6 = Arc::clone(&stop);
        match thread::Builder::new()
            .name("discordlane-accept-v6".into())
            .stack_size(RELAY_STACK_BYTES)
            .spawn(move || {
                let log = |msg: &str| s6.logger.log(msg);
                supervise_listener(
                    v6,
                    &stop6,
                    bind_deadline,
                    LISTENER_RETRY,
                    "IPv6 listener",
                    &log,
                    |l6| {
                        s6.logger
                            .log(&format!("discordlane IPv6 listener ready on {v6}"));
                        accept_loop(l6, Arc::clone(&s6), Arc::clone(&stop6));
                    },
                );
            }) {
            Ok(handle) => listener_threads.push(handle),
            Err(e) => logger.log(&format!("IPv6 listener thread failed: {e}")),
        }
    }

    let listener_v4 =
        match bind_with_time_wait_retry(cfg.bind_v4, &stop, bind_deadline, |msg| logger.log(msg)) {
            Ok(l) => l,
            Err(e) => {
                stop.store(true, Ordering::Release);
                logger.log(&e.to_string());
                for handle in listener_threads {
                    let _ = handle.join();
                }
                drop(
                    state
                        .resolver
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take(),
                );
                resolver_users.wait_zero();
                conn_workers.wait_zero_timeout(Duration::from_secs(2));
                return Err(e);
            }
        };
    logger.log(&format!(
        "discordlane forwarder listening on {} (ipv6={}, mode={}, beta={}, socks5={})",
        cfg.bind_v4,
        cfg.bind_v6
            .map(|a| a.to_string())
            .unwrap_or_else(|| "disabled".into()),
        if cfg.upstream_socks5.is_some() {
            "unsplit via SOCKS5"
        } else {
            cfg.split_mode.as_str()
        },
        cfg.policy.include_beta,
        cfg.upstream_socks5
            .map(|a| a.to_string())
            .unwrap_or_else(|| "none".into()),
    ));

    if cfg.prewarm {
        let prewarm_resolver = state
            .resolver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(prewarm_resolver) = prewarm_resolver {
            let prewarm_policy = cfg.policy;
            let prewarm_logger = Arc::clone(&logger);
            let prewarm_stop = Arc::clone(&stop);
            if let Ok(handle) = thread::Builder::new()
                .name("discordlane-prewarm".into())
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || {
                    let mut ok_count = 0usize;
                    for host in prewarm_policy.hosts() {
                        if prewarm_stop.load(Ordering::Acquire) {
                            return;
                        }
                        let answer = prewarm_resolver.resolve_or_stop(host, &prewarm_stop);
                        if let Some(e) = prewarm_resolver.take_cache_error() {
                            prewarm_logger.log(&format!("cache persistence: {e}"));
                        }
                        if answer.is_ok() {
                            ok_count += 1;
                        }
                    }
                    prewarm_logger.log(&format!(
                        "DoH prewarm complete: {ok_count}/{} hosts cached",
                        prewarm_policy.hosts().count()
                    ));
                })
            {
                listener_threads.push(handle);
            }
        }
    }

    accept_loop(listener_v4, Arc::clone(&state), Arc::clone(&stop));
    stop.store(true, Ordering::Release);
    for handle in listener_threads {
        let _ = handle.join();
    }
    // CDX-R2-4: Drop the shared resolver reference and wait for all active resolver lookups so
    // the background cache writer flushes and releases the persistent `.lock` before returning.
    drop(
        state
            .resolver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(),
    );
    resolver_users.wait_zero();
    conn_workers.wait_zero_timeout(Duration::from_secs(2));
    Ok(())
}

fn accept_loop(listener: TcpListener, state: Arc<SharedState>, stop: Arc<AtomicBool>) {
    while let Some(stream) = accept_until_stopped(&listener, &stop, |e| {
        state.logger.log(&format!("accept error: {e}"));
    }) {
        let Some(guard) = ConnGuard::try_acquire(&state.active_conns, MAX_ACTIVE_CONNS) else {
            state.metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        };

        state.metrics.total_conns.fetch_add(1, Ordering::Relaxed);
        let st = Arc::clone(&state);
        let worker_guard = state.conn_workers.enter();
        let spawned = thread::Builder::new()
            .name("discordlane-conn".into())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                let _worker = worker_guard;
                let _guard = guard;
                handle_connection(stream, st);
            });
        if let Err(e) = spawned {
            state.logger.log(&format!("thread spawn failed: {e}"));
        }
    }
}

fn handle_connection(mut client: TcpStream, state: Arc<SharedState>) {
    let started = Instant::now();
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(CLIENT_HELLO_DEADLINE));
    let _ = client.set_write_timeout(Some(CLIENT_HELLO_DEADLINE));

    if state.stop.load(Ordering::Acquire) {
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    let frame = match read_client_hello_stream_stop(&mut client, &state.stop) {
        Ok(f) => f,
        Err(e) => {
            if !state.stop.load(Ordering::Acquire) {
                state.metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
                state.logger.log(&format!("client hello rejected: {e}"));
            }
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
    };

    if !state.policy.allows(&frame.sni) {
        state.metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
        state
            .logger
            .log(&format!("blocked non-allowlisted SNI: {}", frame.sni));
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    if state.stop.load(Ordering::Acquire) {
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    let mut upstream = if let Some(socks_addr) = state.upstream_socks5 {
        match connect_socks5_domain_stop(socks_addr, &frame.sni, 443, Some(&state.stop)) {
            Ok(s) => s,
            Err(e) => {
                if !state.stop.load(Ordering::Acquire) {
                    state
                        .metrics
                        .upstream_errors
                        .fetch_add(1, Ordering::Relaxed);
                    state
                        .logger
                        .log(&format!("socks5 connect failed for {}: {e}", frame.sni));
                }
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
        }
    } else {
        // Hold `resolver_users` while cloning under the mutex so shutdown cannot drop the final
        // `SharedResolver` before this lookup finishes, then drop the resolver immediately after.
        let resolver_lease = {
            let guard = state.resolver.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .map(|r| (Arc::clone(r), state.resolver_users.enter()))
        };
        let Some((resolver, _lease)) = resolver_lease else {
            let _ = client.shutdown(Shutdown::Both);
            return;
        };
        let result = resolver.resolve_or_stop(&frame.sni, &state.stop);
        if let Some(e) = resolver.take_cache_error() {
            state.logger.log(&format!("cache persistence: {e}"));
        }
        // Release `Arc<SharedResolver>` BEFORE dropping `_lease` and before dialing/relaying.
        drop(resolver);
        drop(_lease);
        let resolution = match result {
            Ok(r) => r,
            Err(e) => {
                if !state.stop.load(Ordering::Acquire) {
                    state
                        .metrics
                        .upstream_errors
                        .fetch_add(1, Ordering::Relaxed);
                    state
                        .logger
                        .log(&format!("DoH resolve failed for {}: {e}", frame.sni));
                }
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
        };

        if state.stop.load(Ordering::Acquire) {
            let _ = client.shutdown(Shutdown::Both);
            return;
        }

        match dial_ipv4_candidates_stop(&resolution.addresses, 443, Some(&state.stop)) {
            Ok(s) => s,
            Err(e) => {
                if !state.stop.load(Ordering::Acquire) {
                    state
                        .metrics
                        .upstream_errors
                        .fetch_add(1, Ordering::Relaxed);
                    state
                        .logger
                        .log(&format!("upstream dial failed for {}: {e}", frame.sni));
                }
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
        }
    };

    // R3-3: Recheck cancellation immediately after connect/negotiation and before transmitting
    // any ClientHello bytes upstream.
    if state.stop.load(Ordering::Acquire) {
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    let _ = upstream.set_nodelay(true);
    if let Err(e) = upstream.set_nonblocking(true) {
        if !state.stop.load(Ordering::Acquire) {
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.logger.log(&format!(
                "upstream nonblocking mode failed for {}: {e}",
                frame.sni
            ));
        }
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    // R5-4: Transmit ClientHello non-blockingly under one aggregate deadline with cancellation
    // checks before every write and across the intentional 15 ms TwoWrites inter-chunk delay.
    let hello_deadline = Instant::now() + CLIENT_HELLO_DEADLINE;
    let stop_flag = &state.stop;
    let write_result: io::Result<()> = if state.upstream_socks5.is_some() {
        let mut raw = crate::tls::wrap_tls_record(frame.record_version, &frame.handshake);
        raw.extend_from_slice(&frame.trailing);
        write_all_nonblocking(&mut upstream, &raw, hello_deadline, Some(stop_flag))
    } else {
        write_split_client_hello_with(
            &frame,
            state.split_mode,
            |chunk| write_all_nonblocking(&mut upstream, chunk, hello_deadline, Some(stop_flag)),
            |dur| {
                let end = Instant::now() + dur;
                while !stop_flag.load(Ordering::Acquire) {
                    let now = Instant::now();
                    if now >= hello_deadline {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    let left = end.saturating_duration_since(now);
                    if left.is_zero() {
                        return Ok(());
                    }
                    let budget = hello_deadline.saturating_duration_since(now);
                    thread::sleep(left.min(budget).min(Duration::from_millis(5)));
                }
                Err(ErrorKind::Interrupted.into())
            },
        )
    };

    if let Err(e) = write_result {
        if !state.stop.load(Ordering::Acquire) {
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.logger.log(&format!(
                "upstream ClientHello write failed for {}: {e}",
                frame.sni
            ));
        }
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    // Clear handshake timeouts BEFORE cloning/relaying so long-lived Discord Gateway
    // WebSockets (41.25s heartbeats) and one-way downloads survive indefinitely.
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    let _ = enable_tcp_keepalive(&client, KEEPALIVE_IDLE_MS, KEEPALIVE_INTERVAL_MS);
    let _ = enable_tcp_keepalive(&upstream, KEEPALIVE_IDLE_MS, KEEPALIVE_INTERVAL_MS);

    // Release SharedState before entering the long-lived relay loop so no relay retains state.
    let logger = Arc::clone(&state.logger);
    let stop = Arc::clone(&state.stop);
    drop(state);

    let outcome = relay_bidirectional_stop(client, upstream, DRAIN_TIMEOUT, Some(&stop));
    let elapsed_ms = started.elapsed().as_millis();
    if let Err(e) = outcome {
        logger.log(&format!(
            "relay {} ended with error after {}ms: {e}",
            frame.sni, elapsed_ms
        ));
    }
}

fn dial_ipv4_candidates_stop(
    ips: &[Ipv4Addr],
    port: u16,
    stop: Option<&AtomicBool>,
) -> io::Result<TcpStream> {
    dial_candidates_stop(ips.iter().map(|ip| SocketAddr::from((*ip, port))), stop)
}

pub(crate) fn dial_candidates(ips: impl IntoIterator<Item = SocketAddr>) -> io::Result<TcpStream> {
    dial_candidates_stop(ips, None)
}

fn dial_candidates_stop(
    ips: impl IntoIterator<Item = SocketAddr>,
    stop: Option<&AtomicBool>,
) -> io::Result<TcpStream> {
    let candidates: Vec<_> = ips.into_iter().take(MAX_UPSTREAM_IPS).collect();
    let mut last_err = io::Error::new(ErrorKind::AddrNotAvailable, "no IPv4 candidates");
    // R4-4: Establish ONE aggregate connection deadline across all candidates and slice remaining
    // budget fairly so three blackholed IPs never hold a worker for 15 seconds.
    let overall = Instant::now() + UPSTREAM_CONNECT_TIMEOUT;
    for (idx, addr) in candidates.iter().copied().enumerate() {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        let Some(rem) = overall.checked_duration_since(Instant::now()) else {
            return Err(ErrorKind::TimedOut.into());
        };
        if rem.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        let left = (candidates.len() - idx) as u32;
        let attempt_deadline = if left <= 1 {
            overall
        } else {
            let slice = (rem / left).max(Duration::from_secs(1)).min(rem);
            Instant::now() + slice
        };
        match connect_tcp_deadline(addr, attempt_deadline, stop) {
            Ok(stream) => {
                if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                    let _ = stream.shutdown(Shutdown::Both);
                    return Err(ErrorKind::Interrupted.into());
                }
                return Ok(stream);
            }
            Err(e)
                if e.kind() == ErrorKind::Interrupted
                    && stop.is_some_and(|s| s.load(Ordering::Acquire)) =>
            {
                return Err(e);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// R4-5: Non-blocking poll-driven exact read under a shared deadline and optional stop flag.
/// Never uses blocking `SO_RCVTIMEO`, avoiding Winsock's post-timeout indeterminate socket state.
fn read_exact_nonblocking(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> io::Result<()> {
    while !buf.is_empty() {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ErrorKind::TimedOut.into());
        };
        if rem.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        let slice_ms = if stop.is_some() {
            rem.min(Duration::from_millis(100))
        } else {
            rem
        }
        .as_millis()
        .clamp(1, i32::MAX as u128) as i32;
        let rev = match poll_stream(stream, POLLRDNORM, slice_ms) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        if rev & POLLNVAL != 0 {
            return Err(io::Error::other("invalid socket during SOCKS5 read"));
        }
        if rev & (POLLRDNORM | POLLHUP | POLLERR) == 0 {
            continue;
        }
        match stream.read(buf) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// R4-5: Non-blocking poll-driven full write under a shared deadline and optional stop flag.
fn write_all_nonblocking(
    stream: &mut TcpStream,
    mut buf: &[u8],
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> io::Result<()> {
    while !buf.is_empty() {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ErrorKind::TimedOut.into());
        };
        if rem.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        let slice_ms = if stop.is_some() {
            rem.min(Duration::from_millis(100))
        } else {
            rem
        }
        .as_millis()
        .clamp(1, i32::MAX as u128) as i32;
        let rev = match poll_stream(stream, POLLWRNORM, slice_ms) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        if rev & POLLNVAL != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid socket during nonblocking write",
            ));
        }
        // R5-2: On Windows, WSAPoll reports POLLWRNORM | POLLHUP on legitimate peer half-close.
        // Still attempt stream.write() so valid half-closed peers succeed and real disconnects
        // surface through the write error.
        if rev & (POLLWRNORM | POLLERR | POLLHUP) == 0 {
            continue;
        }
        match stream.write(buf) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                if rev & (POLLWRNORM | POLLERR) == 0 {
                    thread::sleep(Duration::from_millis(5).min(rem));
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// RFC 1928 no-auth SOCKS5 CONNECT with domain name (`ATYP = 0x03`) for Tier-2b fallback.
pub fn connect_socks5_domain(proxy: SocketAddr, domain: &str, port: u16) -> io::Result<TcpStream> {
    connect_socks5_domain_stop(proxy, domain, port, None)
}

fn connect_socks5_domain_stop(
    proxy: SocketAddr,
    domain: &str,
    port: u16,
    stop: Option<&AtomicBool>,
) -> io::Result<TcpStream> {
    if domain.is_empty() || domain.len() > 255 || !domain.is_ascii() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid domain for SOCKS5",
        ));
    }
    if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
        return Err(ErrorKind::Interrupted.into());
    }
    let deadline = Instant::now() + UPSTREAM_CONNECT_TIMEOUT;
    let mut s = connect_tcp_deadline(proxy, deadline, stop)?;
    if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
        let _ = s.shutdown(Shutdown::Both);
        return Err(ErrorKind::Interrupted.into());
    }
    s.set_nodelay(true)?;
    s.set_nonblocking(true)?;

    write_all_nonblocking(&mut s, &[0x05, 0x01, 0x00], deadline, stop)?;
    let mut greeting_reply = [0u8; 2];
    read_exact_nonblocking(&mut s, &mut greeting_reply, deadline, stop)?;
    if greeting_reply != [0x05, 0x00] {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "SOCKS5 proxy rejected no-auth greeting",
        ));
    }

    let mut req = Vec::with_capacity(7 + domain.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    write_all_nonblocking(&mut s, &req, deadline, stop)?;

    let mut hdr = [0u8; 4];
    read_exact_nonblocking(&mut s, &mut hdr, deadline, stop)?;
    // L-6: RFC 1928 §6 requires VER=0x05 and RSV=0x00 in every reply header.
    if hdr[0] != 0x05 || hdr[2] != 0x00 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "malformed SOCKS5 reply header",
        ));
    }
    if hdr[1] != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS5 CONNECT failed with code 0x{:02x}",
            hdr[1]
        )));
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            read_exact_nonblocking(&mut s, &mut l, deadline, stop)?;
            if l[0] == 0 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "empty SOCKS5 domain address in reply",
                ));
            }
            (l[0] as usize) + 2
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid SOCKS5 ATYP in reply",
            ));
        }
    };
    let mut sink = vec![0u8; skip_len];
    read_exact_nonblocking(&mut s, &mut sink, deadline, stop)?;
    s.set_nonblocking(false)?;
    if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
        let _ = s.shutdown(Shutdown::Both);
        return Err(ErrorKind::Interrupted.into());
    }
    Ok(s)
}

struct PipeBuf {
    data: [u8; 16 * 1024],
    pos: usize,
    len: usize,
    src_eof: bool,
    dst_shutdown: bool,
    blocked_since: Option<Instant>,
}

impl PipeBuf {
    fn new() -> Self {
        Self {
            data: [0u8; 16 * 1024],
            pos: 0,
            len: 0,
            src_eof: false,
            dst_shutdown: false,
            blocked_since: None,
        }
    }

    fn has_pending(&self) -> bool {
        self.pos < self.len
    }

    fn write_budget(&self, now: Instant, timeout: Duration) -> io::Result<Option<Duration>> {
        if !self.has_pending() {
            return Ok(None);
        }
        let Some(start) = self.blocked_since else {
            return Ok(None);
        };
        let left = timeout.saturating_sub(now.saturating_duration_since(start));
        if left.is_zero() {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "relay stalled with pending writes",
            ));
        }
        Ok(Some(left))
    }
    fn needs_read(&self) -> bool {
        !self.src_eof && !self.has_pending()
    }

    fn read_from(&mut self, src: &mut TcpStream) -> io::Result<bool> {
        match src.read(&mut self.data) {
            Ok(0) => {
                self.src_eof = true;
                Ok(true)
            }
            Ok(n) => {
                self.pos = 0;
                self.len = n;
                self.blocked_since = Some(Instant::now());
                Ok(true)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    fn write_to(&mut self, dst: &mut TcpStream) -> io::Result<usize> {
        let mut written = 0usize;
        while self.pos < self.len {
            match dst.write(&self.data[self.pos..self.len]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "zero-byte write during relay",
                    ));
                }
                Ok(n) => {
                    written += n;
                    self.pos += n;
                    self.blocked_since = (self.pos < self.len).then(Instant::now);
                    if self.pos == self.len {
                        self.pos = 0;
                        self.len = 0;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(written),
                Err(e) => return Err(e),
            }
        }
        Ok(written)
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct RelayStats {
    iterations: usize,
    zero_progress_wakeups: usize,
}

/// Deterministic single-thread non-blocking `WSAPoll` bidirectional relay (H5, L11, B1).
/// Uses zero `try_clone()` handles and zero extra relay threads, preserves full half-close
/// semantics, enforces backpressure at 32 KiB per connection, polls only sockets with active
/// interest (avoiding Windows persistent `POLLHUP` busy-spins), backs off 10 ms on zero-progress
/// wakeups, and refreshes `drain_deadline` whenever bytes move so it acts as an idle drain timeout.
#[cfg(all(test, windows))]
fn relay_bidirectional(
    client: TcpStream,
    upstream: TcpStream,
    drain_timeout: Duration,
) -> io::Result<()> {
    relay_bidirectional_stop(client, upstream, drain_timeout, None)
}

fn relay_bidirectional_stop(
    client: TcpStream,
    upstream: TcpStream,
    drain_timeout: Duration,
    stop: Option<&AtomicBool>,
) -> io::Result<()> {
    relay_bidirectional_counted_stop(client, upstream, drain_timeout, stop).map(|_| ())
}

#[cfg(all(test, windows))]
fn relay_bidirectional_counted(
    client: TcpStream,
    upstream: TcpStream,
    drain_timeout: Duration,
) -> io::Result<RelayStats> {
    relay_bidirectional_counted_stop(client, upstream, drain_timeout, None)
}

fn relay_bidirectional_counted_stop(
    mut client: TcpStream,
    mut upstream: TcpStream,
    drain_timeout: Duration,
    stop: Option<&AtomicBool>,
) -> io::Result<RelayStats> {
    client.set_nonblocking(true)?;
    upstream.set_nonblocking(true)?;

    let mut c2u = PipeBuf::new();
    let mut u2c = PipeBuf::new();
    let mut drain_deadline: Option<Instant> = None;
    let mut stats = RelayStats::default();

    let res = (|| -> io::Result<RelayStats> {
        loop {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Ok(stats);
            }
            // Propagate half-close once buffered bytes for that direction are flushed.
            if c2u.src_eof && !c2u.has_pending() && !c2u.dst_shutdown {
                let _ = upstream.shutdown(Shutdown::Write);
                c2u.dst_shutdown = true;
                drain_deadline.get_or_insert_with(|| Instant::now() + drain_timeout);
            }
            if u2c.src_eof && !u2c.has_pending() && !u2c.dst_shutdown {
                let _ = client.shutdown(Shutdown::Write);
                u2c.dst_shutdown = true;
                drain_deadline.get_or_insert_with(|| Instant::now() + drain_timeout);
            }

            if c2u.dst_shutdown && u2c.dst_shutdown {
                return Ok(stats);
            }

            let max_idle_ms = if stop.is_some() {
                STOP_POLL.as_millis() as i32
            } else {
                5_000
            };
            let mut timeout_ms: i32 = match drain_deadline {
                Some(dl) => {
                    let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                        return Ok(stats);
                    };
                    if rem.is_zero() {
                        return Ok(stats);
                    }
                    rem.as_millis().clamp(1, 250) as i32
                }
                None => max_idle_ms,
            };

            let now = Instant::now();
            for pipe in [&c2u, &u2c] {
                if let Some(left) = pipe.write_budget(now, drain_timeout)? {
                    timeout_ms = timeout_ms.min(left.as_millis().clamp(1, 5000) as i32);
                }
            }
            let mut c_events: i16 = 0;
            let mut u_events: i16 = 0;
            if c2u.needs_read() {
                c_events |= POLLRDNORM;
            }
            if u2c.has_pending() {
                c_events |= POLLWRNORM;
            }
            if u2c.needs_read() {
                u_events |= POLLRDNORM;
            }
            if c2u.has_pending() {
                u_events |= POLLWRNORM;
            }

            stats.iterations += 1;
            let (c_rev, u_rev) =
                match poll_sockets(&client, c_events, &upstream, u_events, timeout_ms) {
                    Ok(r) => r,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Ok(stats);
            }

            if (c_events != 0 && c_rev & POLLNVAL != 0) || (u_events != 0 && u_rev & POLLNVAL != 0)
            {
                return Err(io::Error::other("invalid socket during relay"));
            }

            let mut progressed = false;
            let mut moved_bytes: usize = 0;

            // Flush writable directions first to make buffer space immediately.
            if c2u.has_pending() && (u_rev & (POLLWRNORM | POLLERR | POLLHUP) != 0) {
                let n = c2u.write_to(&mut upstream)?;
                if n > 0 {
                    progressed = true;
                    moved_bytes += n;
                }
            }
            if u2c.has_pending() && (c_rev & (POLLWRNORM | POLLERR | POLLHUP) != 0) {
                let n = u2c.write_to(&mut client)?;
                if n > 0 {
                    progressed = true;
                    moved_bytes += n;
                }
            }

            // Always drain readable bytes even when POLLHUP is set so final bytes aren't lost.
            if c2u.needs_read() && (c_rev & (POLLRDNORM | POLLHUP | POLLERR) != 0) {
                if c2u.read_from(&mut client)? {
                    progressed = true;
                    moved_bytes += c2u.len;
                }
                if c2u.has_pending() {
                    let n = c2u.write_to(&mut upstream)?;
                    if n > 0 {
                        progressed = true;
                        moved_bytes += n;
                    }
                }
            }
            if u2c.needs_read() && (u_rev & (POLLRDNORM | POLLHUP | POLLERR) != 0) {
                if u2c.read_from(&mut upstream)? {
                    progressed = true;
                    moved_bytes += u2c.len;
                }
                if u2c.has_pending() {
                    let n = u2c.write_to(&mut client)?;
                    if n > 0 {
                        progressed = true;
                        moved_bytes += n;
                    }
                }
            }

            // B1: Refresh drain deadline whenever bytes move so active half-closed transfers
            // are not truncated at 60 s while stalled peers still expire promptly.
            if drain_deadline.is_some() && moved_bytes > 0 {
                drain_deadline = Some(Instant::now() + drain_timeout);
            }

            // B1: Back off on immediate zero-progress wakeups (e.g. writing to a half-closed
            // peer whose receive buffer is full, where Windows WSAPoll returns POLLHUP in 0 ms).
            if !progressed && (c_rev | u_rev) != 0 {
                stats.zero_progress_wakeups += 1;
                let backoff = match drain_deadline {
                    Some(dl) => dl
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                    None => Duration::from_millis(10),
                };
                if !backoff.is_zero() {
                    thread::sleep(backoff);
                }
            }
        }
    })();

    let _ = client.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
    res
}

fn cache_sibling(path: &Path, suffix: &str) -> Option<PathBuf> {
    crate::doh::cache_sibling(path, suffix).ok()
}

fn log_rotated(path: &Path) -> PathBuf {
    let mut bak = path.as_os_str().to_os_string();
    bak.push(".1");
    PathBuf::from(bak)
}

#[cfg(windows)]
fn is_verbatim_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(
        path.components().next(),
        Some(Component::Prefix(p))
            if matches!(
                p.kind(),
                Prefix::Verbatim(_) | Prefix::VerbatimUNC(_, _) | Prefix::VerbatimDisk(_)
            )
    )
}

#[cfg(windows)]
fn normalize_win_parent(parent: &Path) -> String {
    let mut s = parent.to_string_lossy().replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_owned();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

#[cfg(windows)]
fn normalize_win_leaf(raw: &str, verbatim: bool, strip_ads: bool) -> String {
    let base = if strip_ads {
        raw.split(':').next().unwrap_or(raw)
    } else {
        raw
    };
    if verbatim {
        base.to_owned()
    } else {
        base.trim_end_matches(['.', ' ']).to_owned()
    }
}

fn same_path_text(a: &str, b: &str) -> bool {
    #[cfg(windows)]
    {
        crate::win32::files::ordinal_eq_ignore_case(a, b)
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn starts_with_path_text(s: &str, prefix: &str) -> bool {
    #[cfg(windows)]
    {
        crate::win32::files::ordinal_starts_with_ignore_case(s, prefix)
    }
    #[cfg(not(windows))]
    {
        s.starts_with(prefix)
    }
}

/// Joins a relative symlink target onto a canonicalized parent directory while collapsing `.` and
/// `..` lexically (preserving `\\?\` verbatim prefixes on Windows where `std::path::absolute`
/// would leave `..` uncollapsed) and attaching normal segments literally without `Path::join` ADS
/// replacement pitfalls.
fn join_relative_link(base: &Path, target: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = base.to_path_buf();
    for comp in target.components() {
        match comp {
            Component::Prefix(_) => return target.to_path_buf(),
            Component::RootDir => {
                let mut root = PathBuf::new();
                for c in base.components() {
                    match c {
                        Component::Prefix(_) | Component::RootDir => root.push(c.as_os_str()),
                        _ => break,
                    }
                }
                out = root;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(seg) => crate::doh::append_literal_segment(&mut out, seg),
        }
    }
    out
}

/// Resolves `path` by making it absolute, walking upward to canonicalize the deepest existing
/// ancestor, and following dangling symlinks/junctions via `fs::read_link` (M9-1) while keeping
/// single-letter NTFS ADS leaf segments attached to their parent directory (M9-2).
fn resolve_path_to_buf(path: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let verbatim = is_verbatim_path(path);
    let mut current = std::path::absolute(path).ok()?;

    for _ in 0..32 {
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut cursor = current.as_path();
        let mut followed_link: Option<PathBuf> = None;
        let resolved = loop {
            if let Ok(canon) = fs::canonicalize(cursor) {
                let mut full = canon;
                for (idx, seg) in tail.iter().rev().enumerate() {
                    let is_last = idx + 1 == tail.len();
                    #[cfg(windows)]
                    {
                        if !verbatim && !is_last {
                            let cleaned = seg.to_string_lossy();
                            let trimmed = cleaned.trim_end_matches(['.', ' ']);
                            crate::doh::append_literal_segment(
                                &mut full,
                                std::ffi::OsStr::new(trimmed),
                            );
                            continue;
                        }
                    }
                    let _ = is_last;
                    crate::doh::append_literal_segment(&mut full, seg);
                }
                break Some(full);
            }
            if let Ok(link_target) = fs::read_link(cursor) {
                let mut next = if link_target.is_absolute() {
                    std::path::absolute(&link_target).unwrap_or(link_target)
                } else if let Some(parent) = cursor.parent() {
                    // Canonicalize the link's existing parent directory first so relative `..`
                    // segments resolve against the real post-junction directory rather than the
                    // pre-junction alias path.
                    let real_parent =
                        fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                    join_relative_link(&real_parent, &link_target)
                } else {
                    link_target
                };
                for seg in tail.iter().rev() {
                    crate::doh::append_literal_segment(&mut next, seg);
                }
                followed_link = Some(next);
                break None;
            }
            let Some(name) = cursor.file_name() else {
                break Some(current.clone());
            };
            tail.push(name.to_os_string());
            let Some(parent) = cursor.parent() else {
                break Some(current.clone());
            };
            cursor = parent;
        };
        if let Some(full) = resolved {
            return Some(full);
        }
        let next = followed_link?;
        current = std::path::absolute(&next).unwrap_or(next);
    }
    Some(current)
}

fn resolve_dir_path(dir: &Path) -> Option<String> {
    let input = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    #[cfg(windows)]
    let verbatim = is_verbatim_path(input);
    let resolved = resolve_path_to_buf(input)?;
    #[cfg(windows)]
    {
        let mut parent_str = normalize_win_parent(&resolved);
        if !verbatim && parent_str.len() > 3 {
            parent_str = parent_str.trim_end_matches(['.', ' ']).to_owned();
        }
        Some(parent_str)
    }
    #[cfg(not(windows))]
    {
        let mut parent_str = resolved.to_string_lossy().to_string();
        while parent_str.len() > 1 && parent_str.ends_with('/') {
            parent_str.pop();
        }
        Some(parent_str)
    }
}

/// Resolves `path` to `(parent, leaf)` using `resolve_path_to_buf`, normalizing trailing
/// dots/spaces and NTFS ADS syntax on the final filename.
fn resolve_path_pair(path: &Path, strip_ads: bool) -> Option<(String, String)> {
    #[cfg(windows)]
    let verbatim = is_verbatim_path(path);
    let resolved = resolve_path_to_buf(path)?;
    let raw_leaf = resolved.file_name()?.to_string_lossy().to_string();
    let parent = resolved.parent()?;
    #[cfg(windows)]
    {
        let parent_str = normalize_win_parent(parent);
        let leaf = normalize_win_leaf(&raw_leaf, verbatim, strip_ads);
        Some((parent_str, leaf))
    }
    #[cfg(not(windows))]
    {
        let _ = strip_ads;
        let mut parent_str = parent.to_string_lossy().to_string();
        while parent_str.len() > 1 && parent_str.ends_with('/') {
            parent_str.pop();
        }
        Some((parent_str, raw_leaf))
    }
}

/// L-3, L7-1..L7-3, M8-1..M8-4, L8-1, M9-1, M9-2 & L9-1: Reject colliding `cache_file` and
/// `log_file` targets (including hard links, live or dangling junctions/symlinks, existing 8.3
/// short aliases, NTFS `$UpCase` case equivalences, single-letter and general ADS streams, and
/// raw `.lock`/`.bak`/`.corrupt`/`.tmp-*`/`.1` siblings) before opening either file.
fn cache_and_log_collide(cache: &Path, log: &Path) -> bool {
    let mut cache_targets = vec![cache.to_path_buf()];
    for suffix in [".lock", ".bak", ".corrupt"] {
        if let Some(sib) = cache_sibling(cache, suffix) {
            cache_targets.push(sib);
        }
    }
    let log_targets = [log.to_path_buf(), log_rotated(log)];

    #[cfg(windows)]
    {
        // M8-1 & L8-1: Compare raw Win32 file identities across primary targets and existing
        // siblings without rejecting hard links (`links > 1`) or path symlinks/junctions.
        let cache_ids: Vec<_> = cache_targets
            .iter()
            .filter_map(|p| crate::win32::files::raw_file_identity(p))
            .collect();
        for lp in &log_targets {
            if let Some(lid) = crate::win32::files::raw_file_identity(lp)
                && cache_ids.contains(&lid)
            {
                return true;
            }
        }
    }

    let log_pairs: Vec<_> = log_targets
        .iter()
        .filter_map(|p| resolve_path_pair(p, true))
        .collect();
    if log_pairs.is_empty() {
        return false;
    }

    for cp in &cache_targets {
        let Some((c_parent, c_leaf)) = resolve_path_pair(cp, true) else {
            continue;
        };
        if log_pairs.iter().any(|(l_parent, l_leaf)| {
            same_path_text(&c_parent, l_parent) && same_path_text(&c_leaf, l_leaf)
        }) {
            return true;
        }
    }

    // L9-1: Resolve ONLY the parent directory of `<cache>.tmp-` and keep the filename prefix
    // strictly lexical so a symlink literally named `<cache>.tmp-` can neither cause a false
    // positive on its target nor hide real `<cache>.tmp-<pid>-<seq>` collisions.
    if let Some(tmp_prefix) = cache_sibling(cache, ".tmp-")
        && let Some(t_leaf) = tmp_prefix
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
        && let Some(t_parent) = tmp_prefix.parent().and_then(resolve_dir_path)
        && log_pairs.iter().any(|(l_parent, l_leaf)| {
            same_path_text(&t_parent, l_parent) && starts_with_path_text(l_leaf, &t_leaf)
        })
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_guard_enforces_limit_and_recovers_on_drop() {
        let active = Arc::new(AtomicUsize::new(0));
        let g1 = ConnGuard::try_acquire(&active, 2).unwrap();
        let g2 = ConnGuard::try_acquire(&active, 2).unwrap();
        assert!(ConnGuard::try_acquire(&active, 2).is_none());
        assert_eq!(active.load(Ordering::Acquire), 2);
        drop(g1);
        assert_eq!(active.load(Ordering::Acquire), 1);
        let g3 = ConnGuard::try_acquire(&active, 2).unwrap();
        drop(g2);
        drop(g3);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn logger_falls_back_to_stderr_and_reopens_after_a_failure() {
        let dir = crate::test_dir("logger");
        // A file where the log directory should be makes every open fail.
        let blocker = dir.join("logs");
        fs::write(&blocker, b"not a directory").unwrap();
        let path = blocker.join("discordlane.log");
        let logger = RotatingLogger::open(Some(&path));
        logger.log("lost to stderr");
        assert!(logger.state.lock().unwrap().file.is_none());
        assert!(logger.state.lock().unwrap().retry_at.is_some());
        fs::remove_file(&blocker).unwrap();
        logger.log("still throttled");
        assert!(logger.state.lock().unwrap().file.is_none());
        logger.state.lock().unwrap().retry_at = Some(Instant::now());
        logger.log("recovered");
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.ends_with("] recovered\n") && !text.contains("lost"),
            "{text}"
        );
        drop(logger);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn logger_rotates_and_retries_a_rotation_blocked_by_another_process() {
        let dir = crate::test_dir("logger");
        let path = dir.join("discordlane.log");
        let full = vec![b'x'; MAX_LOG_BYTES as usize];
        fs::write(&path, &full).unwrap();
        let logger = RotatingLogger::open(Some(&path));
        logger.log("rotated");
        assert_eq!(fs::read(dir.join("discordlane.log.1")).unwrap(), full);
        assert!(fs::read_to_string(&path).unwrap().ends_with("] rotated\n"));
        drop(logger);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            fs::write(&path, &full).unwrap();
            // CDX-R1-20: A reader sharing read+write without delete sharing must NOT destroy `.1`
            // or the active log during a transient rotation failure.
            let old_backup = b"older backup".to_vec();
            fs::write(dir.join("discordlane.log.1"), &old_backup).unwrap();
            fs::write(&path, &full).unwrap();
            let rw_no_delete = OpenOptions::new()
                .read(true)
                .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE (no DELETE)
                .open(&path)
                .unwrap();
            let (file, complete) = reopen_log(&path, true);
            assert!(file.is_some() && !complete);
            assert_eq!(fs::read(dir.join("discordlane.log.1")).unwrap(), old_backup);
            assert_eq!(fs::read(&path).unwrap().len(), full.len());
            drop(file);
            drop(rw_no_delete);
            let (file, complete) = reopen_log(&path, true);
            assert!(file.is_some() && complete);
            assert_eq!(fs::read(dir.join("discordlane.log.1")).unwrap(), full);
            drop(file);
            let lock = OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path)
                .unwrap();
            assert!(matches!(reopen_log(&path, true), (None, false)));
            drop(lock);
            let (file, complete) = reopen_log(&path, true);
            assert!(file.is_some() && complete);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bound_accept_loop_and_socks5_mode_stop_cleanly_without_wake_connection() {
        let dir = crate::test_dir("socks5-stop");
        let cache = dir.join("lkg.cache");
        // Hold the cache lock with another resolver; SOCKS5 mode must not touch it or prewarm.
        let _holder = SharedResolver::new(Some(&cache)).unwrap();
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind_v4 = probe.local_addr().unwrap();
        drop(probe);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let cfg = ForwarderConfig {
            bind_v4,
            bind_v6: None,
            http_redirect: false,
            upstream_socks5: Some("127.0.0.1:10808".parse().unwrap()),
            cache_file: Some(cache),
            log_file: Some(dir.join("discordlane.log")),
            prewarm: true,
            ..ForwarderConfig::default()
        };
        let worker = thread::spawn(move || run_forwarder(cfg, flag));
        let started = Instant::now();
        while TcpStream::connect_timeout(&bind_v4, Duration::from_millis(50)).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "forwarder did not bind"
            );
            thread::sleep(Duration::from_millis(20));
        }
        // Stop with NO subsequent wake connection; WSAPoll must wake within STOP_POLL.
        let stopping = Instant::now();
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert!(
            stopping.elapsed() < Duration::from_secs(2),
            "bound listener did not exit promptly: {:?}",
            stopping.elapsed()
        );
        drop(_holder);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn closed_bind_window_skips_owner_inspection() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap();
        let started = Instant::now();
        for (stopped, deadline) in [(false, started), (true, started + Duration::from_secs(60))] {
            let stop = AtomicBool::new(stopped);
            let e = bind_with_time_wait_retry(addr, &stop, deadline, |m| panic!("logged: {m}"))
                .unwrap_err();
            assert!(e.raw_os_error().is_some(), "{e}");
        }
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn supervised_listener_recovers_after_the_bind_window_without_log_spam() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let (sink, flag) = (Arc::clone(&lines), Arc::clone(&stop));
        let worker = thread::spawn(move || {
            let log = |m: &str| sink.lock().unwrap().push(m.to_owned());
            let retry = (Duration::from_millis(20), Duration::from_millis(80));
            supervise_listener(addr, &flag, Instant::now(), retry, "test", &log, |l| {
                l.accept().unwrap();
            });
        });
        // Several backoff rounds fail while the port stays taken.
        thread::sleep(Duration::from_millis(400));
        assert_eq!(lines.lock().unwrap().len(), 1);
        drop(holder);
        let deadline = Instant::now() + Duration::from_secs(5);
        while TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err() {
            assert!(Instant::now() < deadline, "listener did not recover");
            thread::sleep(Duration::from_millis(20));
        }
        worker.join().unwrap();
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("Warning: test") && lines[1].contains("recovered"));
        assert!(!stop.load(Ordering::Acquire));
    }

    #[test]
    fn supervised_listener_stops_promptly_during_backoff() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            supervise_listener(
                addr,
                &flag,
                Instant::now(),
                LISTENER_RETRY,
                "test",
                &|_| {},
                |_| panic!("bound a taken port"),
            );
        });
        thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(holder);
    }

    #[test]
    fn socks5_client_handshake_works_against_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            s.write_all(&[0x05, 0x00]).unwrap();

            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            assert_eq!(&hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut domain = vec![0u8; hdr[4] as usize];
            s.read_exact(&mut domain).unwrap();
            assert_eq!(domain, b"discord.com");
            let mut port = [0u8; 2];
            s.read_exact(&mut port).unwrap();
            assert_eq!(u16::from_be_bytes(port), 443);

            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            s.write_all(b"HELLO").unwrap();
        });

        let mut client = connect_socks5_domain(addr, "discord.com", 443).unwrap();
        let mut msg = [0u8; 5];
        client.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"HELLO");
        srv.join().unwrap();
    }

    /// Audit live check #4 (H5 & B1): verify a half-open stuck peer unblocks promptly
    /// AND does NOT busy-spin CPU on Windows persistent POLLHUP.
    #[cfg(windows)]
    #[test]
    fn relay_drain_timeout_unblocks_stuck_half_open_peer() {
        let l_client = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_addr = l_client.local_addr().unwrap();
        let u_addr = l_up.local_addr().unwrap();

        let client_side = TcpStream::connect(c_addr).unwrap();
        let (relay_client, _) = l_client.accept().unwrap();

        let relay_up = TcpStream::connect(u_addr).unwrap();
        let (_stuck_upstream, _) = l_up.accept().unwrap();

        // Client immediately closes its side; upstream stays open and silent forever.
        drop(client_side);

        let started = Instant::now();
        let stats = relay_bidirectional_counted(relay_client, relay_up, Duration::from_millis(200))
            .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "relay failed to unblock stuck peer promptly: took {elapsed:?}"
        );
        assert!(
            stats.iterations < 30,
            "relay busy-spun on half-open peer: {} iterations in {elapsed:?} (zero_progress={})",
            stats.iterations,
            stats.zero_progress_wakeups
        );
        assert_eq!(
            stats.zero_progress_wakeups, 0,
            "inactive half-closed socket should not be polled by WSAPoll"
        );
    }

    /// Audit B1 regression test (row 5): writing to a half-closed peer that has stopped reading
    /// causes Windows WSAPoll(WRNORM) to return POLLHUP in 0 ms; verify 10 ms backoff bounds loop.
    #[cfg(windows)]
    #[test]
    fn relay_does_not_busy_spin_when_writing_to_full_half_closed_peer() {
        let l_client = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_addr = l_client.local_addr().unwrap();
        let u_addr = l_up.local_addr().unwrap();

        let client_side = TcpStream::connect(c_addr).unwrap();
        let (relay_client, _) = l_client.accept().unwrap();
        let relay_up = TcpStream::connect(u_addr).unwrap();
        let (mut upstream_side, _) = l_up.accept().unwrap();

        // Client half-closes its write side (triggers persistent POLLHUP on Windows) and
        // never reads from its receive buffer while staying open.
        client_side.shutdown(Shutdown::Write).unwrap();

        // Upstream floods bytes until loopback send/recv buffers saturate, then blocks until relay exits.
        let sender = thread::spawn(move || {
            let chunk = [0xABu8; 64 * 1024];
            for _ in 0..256 {
                if upstream_side.write_all(&chunk).is_err() {
                    break;
                }
            }
        });

        let started = Instant::now();
        let stats = relay_bidirectional_counted(relay_client, relay_up, Duration::from_millis(200))
            .unwrap();
        let elapsed = started.elapsed();
        drop(client_side);
        let _ = sender.join();

        assert!(
            elapsed < Duration::from_secs(3),
            "relay failed to finish drain timeout against non-reading half-closed peer: {elapsed:?}"
        );
        assert!(
            stats.zero_progress_wakeups >= 1,
            "expected Windows POLLHUP zero-progress condition to be exercised (stats={stats:?})"
        );
        assert!(
            stats.zero_progress_wakeups <= 30,
            "relay busy-spun while writing to full half-closed peer: {stats:?} in {elapsed:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn relay_handles_large_one_way_transfer_with_backpressure() {
        let l_client = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_addr = l_client.local_addr().unwrap();
        let u_addr = l_up.local_addr().unwrap();

        let mut client_side = TcpStream::connect(c_addr).unwrap();
        let (relay_client, _) = l_client.accept().unwrap();
        let relay_up = TcpStream::connect(u_addr).unwrap();
        let (mut upstream_side, _) = l_up.accept().unwrap();

        let payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let relay_thread = thread::spawn(move || {
            relay_bidirectional(relay_client, relay_up, Duration::from_secs(5)).unwrap();
        });
        let sender = thread::spawn(move || {
            upstream_side.write_all(&payload).unwrap();
            upstream_side.shutdown(Shutdown::Write).unwrap();
            let mut reply = Vec::new();
            upstream_side.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"ACK");
        });

        let mut received = Vec::with_capacity(expected.len());
        client_side.read_to_end(&mut received).unwrap();
        assert_eq!(received, expected);
        client_side.write_all(b"ACK").unwrap();
        client_side.shutdown(Shutdown::Write).unwrap();

        sender.join().unwrap();
        relay_thread.join().unwrap();
    }

    #[test]
    fn only_pending_direction_times_out() {
        let mut p = PipeBuf::new();
        let start = Instant::now();
        let later = start + Duration::from_secs(61);
        assert!(p.write_budget(later, DRAIN_TIMEOUT).unwrap().is_none());
        p.len = 1;
        p.blocked_since = Some(start);
        assert_eq!(
            p.write_budget(later, DRAIN_TIMEOUT).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        p.blocked_since = Some(later);
        assert_eq!(
            p.write_budget(later, DRAIN_TIMEOUT).unwrap(),
            Some(DRAIN_TIMEOUT)
        );
    }

    #[cfg(windows)]
    #[test]
    fn open_peer_with_blocked_writes_times_out_without_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (c, _) = listener.accept().unwrap();
        let u = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let result = relay_bidirectional(c, u, Duration::from_millis(240));
            let _ = tx.send(result);
        });
        let send = thread::spawn(move || {
            let buf = [7; 32 * 1024];
            while peer.write_all(&buf).is_ok() {}
        });
        let result = rx.recv_timeout(Duration::from_secs(8));
        drop(client);
        worker.join().unwrap();
        send.join().unwrap();
        assert_eq!(result.unwrap().unwrap_err().kind(), ErrorKind::TimedOut);
    }

    #[cfg(windows)]
    #[test]
    fn direct_shutdown_closes_idle_relay_and_releases_persistent_cache_lock() {
        let dir = crate::test_dir("shutdown-cache-lock");
        let cache = dir.join("lkg.cache");
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind_v4 = probe.local_addr().unwrap();
        drop(probe);

        // Start a direct-mode forwarder with a persistent disk cache and an active idle relay.
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let cfg = ForwarderConfig {
            bind_v4,
            bind_v6: None,
            http_redirect: false,
            upstream_socks5: None,
            cache_file: Some(cache.clone()),
            log_file: Some(dir.join("discordlane.log")),
            prewarm: false,
            ..ForwarderConfig::default()
        };
        let worker = thread::spawn(move || run_forwarder(cfg, flag));
        let started = Instant::now();
        let mut client = loop {
            if let Ok(s) = TcpStream::connect_timeout(&bind_v4, Duration::from_millis(50)) {
                break s;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "forwarder did not bind"
            );
            thread::sleep(Duration::from_millis(20));
        };
        // Also verify stop-aware relay shutdown directly on an idle open relay pair.
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_peer = TcpStream::connect(l1.local_addr().unwrap()).unwrap();
        let (rc, _) = l1.accept().unwrap();
        let ru = TcpStream::connect(l2.local_addr().unwrap()).unwrap();
        let (_u_peer, _) = l2.accept().unwrap();
        let relay_stop = Arc::new(AtomicBool::new(false));
        let rf = Arc::clone(&relay_stop);
        let relay_job =
            thread::spawn(move || relay_bidirectional_stop(rc, ru, DRAIN_TIMEOUT, Some(&rf)));
        thread::sleep(Duration::from_millis(50));
        let rs = Instant::now();
        relay_stop.store(true, Ordering::Release);
        relay_job.join().unwrap().unwrap();
        assert!(
            rs.elapsed() < Duration::from_secs(2),
            "idle relay did not stop promptly: {:?}",
            rs.elapsed()
        );
        drop(c_peer);

        // R4-8: Send a VALID incomplete TLS ClientHello header so the connection worker blocks
        // waiting for the remaining payload bytes until `stop` cancels it promptly.
        let _ = client.write_all(&[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00]);
        thread::sleep(Duration::from_millis(50));
        let stopping = Instant::now();
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert!(
            stopping.elapsed() < Duration::from_secs(2),
            "forwarder shutdown stalled on partial TLS ClientHello: {:?}",
            stopping.elapsed()
        );
        // R5-5: Verify the worker closed our accepted socket and released the persistent cache
        // lock before dropping the client peer (Windows SO_EXCLUSIVEADDRUSE port reuse can lag
        // behind socket closure while an unclosed peer keeps TCP teardown in flight).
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
            other => panic!("server did not close partial TLS client socket: {other:?}"),
        }
        let reopened = SharedResolver::new(Some(&cache)).unwrap();
        drop(reopened);
        drop(client);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn slow_socks5_proxy_succeeds_across_multiple_poll_slices() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            // Sleep longer than the 100ms cancellation poll slice to prove non-blocking poll
            // handles legitimate slow proxies without corrupting Winsock socket state (R4-5).
            thread::sleep(Duration::from_millis(220));
            s.write_all(&[0x05, 0x00]).unwrap();
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let mut rest = vec![0u8; (hdr[4] as usize) + 2];
            s.read_exact(&mut rest).unwrap();
            thread::sleep(Duration::from_millis(220));
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            s.write_all(b"SLOWOK").unwrap();
        });
        let stop = AtomicBool::new(false);
        let mut client = connect_socks5_domain_stop(addr, "discord.com", 443, Some(&stop)).unwrap();
        let mut msg = [0u8; 6];
        client.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"SLOWOK");
        srv.join().unwrap();
    }

    #[test]
    fn delayed_socks5_shutdown_aborts_before_transmitting_client_hello() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let fwd_probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind_v4 = fwd_probe.local_addr().unwrap();
        drop(fwd_probe);

        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let proxy_srv = thread::spawn(move || {
            let (mut s, _) = proxy_listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[0x05, 0x00]).unwrap();
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let mut rest = vec![0u8; (hdr[4] as usize) + 2];
            s.read_exact(&mut rest).unwrap();
            let _ = seen_tx.send(());
            // Hold the CONNECT reply until shutdown has been triggered.
            let _ = release_rx.recv_timeout(Duration::from_secs(3));
            let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
            let mut extra = [0u8; 16];
            match s.read(&mut extra) {
                Ok(0) | Err(_) => 0usize,
                Ok(n) => n,
            }
        });

        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let cfg = ForwarderConfig {
            bind_v4,
            bind_v6: None,
            http_redirect: false,
            upstream_socks5: Some(proxy_addr),
            prewarm: false,
            ..ForwarderConfig::default()
        };
        let worker = thread::spawn(move || run_forwarder(cfg, flag));
        let connect_deadline = Instant::now() + Duration::from_secs(5);
        let mut client = loop {
            if let Ok(s) = TcpStream::connect_timeout(&bind_v4, Duration::from_millis(50)) {
                break s;
            }
            assert!(
                Instant::now() < connect_deadline && !worker.is_finished(),
                "forwarder did not start listening for SOCKS5 test"
            );
            thread::sleep(Duration::from_millis(20));
        };
        let ch = crate::tls::wrap_tls_record(
            [3, 1],
            &crate::tls::build_synthetic_client_hello("discord.com", 256).unwrap(),
        );
        client.write_all(&ch).unwrap();
        seen_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        let stopping = Instant::now();
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert!(
            stopping.elapsed() < Duration::from_secs(2),
            "SOCKS5 shutdown stalled: {:?}",
            stopping.elapsed()
        );
        let _ = release_tx.send(());
        let trailing_bytes = proxy_srv.join().unwrap();
        assert_eq!(
            trailing_bytes, 0,
            "ClientHello must never be sent after shutdown"
        );
    }

    #[test]
    fn rejects_conflicting_tls_http_and_mismatched_family_binds() {
        let stop = Arc::new(AtomicBool::new(false));
        for cfg in [
            ForwarderConfig {
                bind_v4: "[::1]:443".parse().unwrap(),
                ..ForwarderConfig::default()
            },
            ForwarderConfig {
                bind_v6: Some("127.77.0.1:443".parse().unwrap()),
                ..ForwarderConfig::default()
            },
            ForwarderConfig {
                bind_v4: "127.77.0.1:80".parse().unwrap(),
                http_redirect: true,
                ..ForwarderConfig::default()
            },
            ForwarderConfig {
                bind_v6: Some("[::1]:80".parse().unwrap()),
                http_redirect: true,
                ..ForwarderConfig::default()
            },
        ] {
            let err = run_forwarder(cfg, Arc::clone(&stop)).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        }
    }

    #[test]
    fn write_all_nonblocking_cancels_under_backpressure_and_allows_half_close() {
        // R5-2: Writing to a peer that has legitimately half-closed its write side must succeed.
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let reader = thread::spawn(move || {
            let (mut s, _) = l1.accept().unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            got
        });
        let mut c1 = TcpStream::connect(a1).unwrap();
        c1.set_nonblocking(true).unwrap();
        thread::sleep(Duration::from_millis(30));
        let stop1 = AtomicBool::new(false);
        write_all_nonblocking(
            &mut c1,
            b"half-close-ok",
            Instant::now() + Duration::from_secs(2),
            Some(&stop1),
        )
        .unwrap();
        drop(c1);
        assert_eq!(reader.join().unwrap(), b"half-close-ok");

        // R5-4: A backpressured nonblocking write must abort promptly when `stop` is triggered.
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a2 = l2.local_addr().unwrap();
        let mut c2 = TcpStream::connect(a2).unwrap();
        let (_stalled_peer, _) = l2.accept().unwrap();
        c2.set_nonblocking(true).unwrap();
        // Fill OS loopback send/recv buffers until WouldBlock so `write_all_nonblocking`
        // deterministically enters WSAPoll regardless of Windows TCP loopback autotuning.
        let chunk = [0x55u8; 64 * 1024];
        let fill_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                Instant::now() < fill_deadline,
                "could not fill loopback buffer"
            );
            match c2.write(&chunk) {
                Ok(0) => panic!("unexpected zero write filling loopback buffer"),
                Ok(_) => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected error filling loopback buffer: {e}"),
            }
        }
        let stop2 = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&stop2);
        let killer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            trigger.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let err = write_all_nonblocking(
            &mut c2,
            &chunk,
            Instant::now() + Duration::from_secs(10),
            Some(&stop2),
        )
        .unwrap_err();
        killer.join().unwrap();
        assert_eq!(err.kind(), ErrorKind::Interrupted);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "backpressured nonblocking write did not cancel promptly: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn rejects_malformed_socks5_reply_and_colliding_cache_log_paths() {
        // L-6: Nonzero RSV byte and zero-length domain ATYP=0x03 must fail with InvalidData.
        for bad_reply in [
            &[0x05u8, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0][..],
            &[0x05u8, 0x00, 0x00, 0x03, 0x00, 0x00, 0x50][..],
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let reply = bad_reply.to_vec();
            let srv = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut greet = [0u8; 3];
                s.read_exact(&mut greet).unwrap();
                s.write_all(&[0x05, 0x00]).unwrap();
                let mut hdr = [0u8; 5];
                s.read_exact(&mut hdr).unwrap();
                let mut rest = vec![0u8; (hdr[4] as usize) + 2];
                s.read_exact(&mut rest).unwrap();
                s.write_all(&reply).unwrap();
            });
            let err = connect_socks5_domain(addr, "discord.com", 443).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
            srv.join().unwrap();
        }

        // L-3, L7-1..L7-2, M8-1..M8-4, L8-1 & L8-5: Colliding cache_file and log_file targets
        // must be rejected before opening either file. Keep cross-platform cases unconditional and
        // gate Windows NTFS-specific aliases with `#[cfg(windows)]`.
        let dir = crate::test_dir("cache-log-collide");
        let cache = dir.join("doh.cache");
        let initial = "discordlane-doh-cache-v1\ndiscord.com\t1000\t60\t162.159.128.233\n";
        fs::write(&cache, initial).unwrap();
        let assert_rejected = |c: &Path, l: &Path| {
            let stop = Arc::new(AtomicBool::new(true));
            let err = run_forwarder(
                ForwarderConfig {
                    bind_v4: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                    cache_file: Some(c.to_path_buf()),
                    log_file: Some(l.to_path_buf()),
                    prewarm: false,
                    ..ForwarderConfig::default()
                },
                stop,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{c:?} vs {l:?}: {err}");
        };
        for bad_log in [
            cache.clone(),
            dir.join("doh.cache.corrupt"),
            dir.join("doh.cache.lock"),
            dir.join("doh.cache.bak"),
            dir.join("doh.cache.tmp-1"),
        ] {
            assert_rejected(&cache, &bad_log);
        }
        assert!(cache_and_log_collide(
            &dir.join("discordlane.log.1"),
            &dir.join("discordlane.log")
        ));
        assert!(!cache_and_log_collide(
            &dir.join("doh.cache"),
            &dir.join("discordlane.log")
        ));
        #[cfg(windows)]
        {
            for bad_log in [dir.join("DOH.CACHE"), dir.join("doh.cache::$DATA")] {
                assert_rejected(&cache, &bad_log);
            }
            // M8-1: Hard-linked cache and log files must be rejected without touching the cache.
            let hl_log = dir.join("hardlinked.log");
            fs::hard_link(&cache, &hl_log).unwrap();
            assert_rejected(&cache, &hl_log);

            // L8-1: Existing quarantine sibling reachable through a distinct path alias (hard link).
            let corrupt = dir.join("doh.cache.corrupt");
            fs::write(&corrupt, b"quarantined").unwrap();
            let corrupt_alias = dir.join("corrupt-alias.log");
            fs::hard_link(&corrupt, &corrupt_alias).unwrap();
            assert_rejected(&cache, &corrupt_alias);
            assert_eq!(fs::read(&corrupt).unwrap(), b"quarantined");

            // M8-2: NTFS $UpCase case equivalences (including Greek sigma word-final forms).
            assert!(cache_and_log_collide(
                &dir.join("Önbellek.dat"),
                &dir.join("önbellek.dat")
            ));
            assert!(cache_and_log_collide(&dir.join("Xσ.1"), &dir.join("XΣ")));

            // M8-3: Raw siblings constructed before trailing-dot trimming.
            assert!(cache_and_log_collide(
                &dir.join("state."),
                &dir.join("state..corrupt")
            ));
            assert!(cache_and_log_collide(
                &dir.join("trace..1"),
                &dir.join("trace.")
            ));

            // M8-4 & M9-1: Both live junctions (with missing subdirs) and dangling junctions
            // (whose target directory does not exist yet) must be detected before creation.
            let real_root = dir.join("real");
            let junc_root = dir.join("junc");
            fs::create_dir(&real_root).unwrap();
            let mklink =
                std::process::Command::new(crate::win32::system32_dir().unwrap().join("cmd.exe"))
                    .current_dir(&dir)
                    .args(["/d", "/v:off", "/c", "mklink", "/J", "junc", "real"])
                    .output()
                    .unwrap();
            assert!(mklink.status.success(), "{mklink:?}");
            assert!(cache_and_log_collide(
                &real_root.join("missing").join("state"),
                &junc_root.join("missing").join("state")
            ));
            assert!(cache_and_log_collide(
                &real_root.join("missing.").join("state"),
                &junc_root.join("missing").join("state")
            ));
            // M9-1: Remove `real` so `junc` becomes a dangling directory reparse point.
            fs::remove_dir(&real_root).unwrap();
            assert!(cache_and_log_collide(
                &junc_root.join("state"),
                &real_root.join("state")
            ));
            assert!(cache_and_log_collide(
                &junc_root.join("state"),
                &real_root.join("state.tmp-1")
            ));
            fs::remove_dir(&junc_root).unwrap();

            // M9-2, M10-1 & M10-2: Single-letter NTFS ADS filenames (`x` vs `x::$DATA`), drive-
            // relative sibling paths (`C:state` vs `<cwd>\state.lock`), and shared cache/forwarder
            // sibling construction (`C:\data\c:probe` -> `C:\data\c:probe.lock`) must stay exact.
            let empty_dir = dir.join("single-letter");
            fs::create_dir(&empty_dir).unwrap();
            let mut single_ads = empty_dir.clone();
            crate::doh::append_literal_segment(&mut single_ads, std::ffi::OsStr::new("x::$DATA"));
            assert!(cache_and_log_collide(&empty_dir.join("x"), &single_ads));

            let mut ads_probe = empty_dir.clone();
            crate::doh::append_literal_segment(&mut ads_probe, std::ffi::OsStr::new("c:probe"));
            let mut expected_probe_lock = empty_dir.clone();
            crate::doh::append_literal_segment(
                &mut expected_probe_lock,
                std::ffi::OsStr::new("c:probe.lock"),
            );
            assert_eq!(
                crate::doh::cache_sibling(&ads_probe, ".lock").unwrap(),
                expected_probe_lock
            );

            let cwd = std::env::current_dir().unwrap();
            if let Some(drive) = cwd.to_string_lossy().get(..2)
                && drive.as_bytes()[0].is_ascii_alphabetic()
                && drive.as_bytes()[1] == b':'
            {
                let drive_rel_cache = PathBuf::from(format!("{drive}discordlane-drive-rel-state"));
                assert_eq!(
                    crate::doh::cache_sibling(&drive_rel_cache, ".lock").unwrap(),
                    PathBuf::from(format!("{drive}discordlane-drive-rel-state.lock"))
                );
                assert!(cache_and_log_collide(
                    &drive_rel_cache,
                    &cwd.join("discordlane-drive-rel-state.lock")
                ));
                assert!(cache_and_log_collide(
                    &drive_rel_cache,
                    &cwd.join("discordlane-drive-rel-state.tmp-1")
                ));
            }

            // L9-1: A reparse point literally named `<cache>.tmp-` must NOT redirect prefix checks.
            let tmp_dir = dir.join("tmp-prefix");
            fs::create_dir(&tmp_dir).unwrap();
            let marker = tmp_dir.join("marker");
            fs::create_dir(&marker).unwrap();
            let mk_tmp =
                std::process::Command::new(crate::win32::system32_dir().unwrap().join("cmd.exe"))
                    .current_dir(&tmp_dir)
                    .args(["/d", "/v:off", "/c", "mklink", "/J", "state.tmp-", "marker"])
                    .output()
                    .unwrap();
            assert!(mk_tmp.status.success(), "{mk_tmp:?}");
            assert!(!cache_and_log_collide(
                &tmp_dir.join("state"),
                &tmp_dir.join("marker.log")
            ));
            assert!(cache_and_log_collide(
                &tmp_dir.join("state"),
                &tmp_dir.join("state.tmp-1")
            ));
            fs::remove_dir(tmp_dir.join("state.tmp-")).unwrap();

            // Relative symlink target joined onto a canonicalized verbatim post-junction parent
            // must collapse `..` against the real directory rather than the pre-junction path.
            assert_eq!(
                join_relative_link(Path::new(r"\\?\C:\t\b\c\real"), Path::new(r"..\shared\lkg")),
                PathBuf::from(r"\\?\C:\t\b\c\shared\lkg")
            );
            assert_eq!(
                join_relative_link(Path::new(r"\\?\C:\t\b\c\real"), Path::new(r"\shared\lkg")),
                PathBuf::from(r"\\?\C:\shared\lkg")
            );
        }
        assert_eq!(fs::read_to_string(&cache).unwrap(), initial);
        fs::remove_dir_all(dir).unwrap();
    }
}
