//! DNS-over-HTTPS A lookups. The five numeric HTTPS origins require no system
//! DNS bootstrap. Successful answers are restricted to the queried CNAME chain.
mod cache;
#[cfg(windows)]
mod winhttp;
mod wire;

use crate::config::normalize_hostname;
use cache::{Cache, now};
use std::collections::{BTreeSet, HashMap};
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use wire::Answer;

/// Longest fresh lifetime the shared forwarder grants any answer, including disk-loaded ones.
const SHARED_MAX_TTL: u32 = 3600;
fn shared_ttl(ttl: u32) -> u32 {
    ttl.min(SHARED_MAX_TTL)
}
const MAX_FAILURES: usize = 256;
const TOTAL_BUDGET: Duration = Duration::from_secs(12);
const LKG_BUDGET: Duration = Duration::from_secs(3);
const FAILURE_COOLDOWN: Duration = Duration::from_secs(15);

pub(crate) use cache::{append_literal_segment, sibling as cache_sibling};
pub use wire::public_address;

#[derive(Debug, Clone, Copy)]
pub struct Endpoint {
    pub provider: &'static str,
    address: &'static str,
}
impl Endpoint {
    pub fn address(self) -> &'static str {
        self.address
    }
}
pub const ENDPOINTS: [Endpoint; 5] = [
    Endpoint {
        provider: "Cloudflare",
        address: "1.1.1.1",
    },
    Endpoint {
        provider: "Cloudflare",
        address: "1.0.0.1",
    },
    Endpoint {
        provider: "Google",
        address: "8.8.8.8",
    },
    Endpoint {
        provider: "Google",
        address: "8.8.4.4",
    },
    Endpoint {
        provider: "Quad9",
        address: "9.9.9.9",
    },
];

/// M-7, CDX-R1-12 & M-2: Starts with the endpoint that answered last and wraps around all origins.
/// Divides remaining budget fairly across all remaining endpoints without a floor that could
/// starve later providers during a short 3-second stale refresh.
fn endpoint_order(first: usize) -> impl Iterator<Item = (usize, Endpoint)> {
    let start = first % ENDPOINTS.len();
    (0..ENDPOINTS.len()).map(move |i| {
        let index = (start + i) % ENDPOINTS.len();
        (index, ENDPOINTS[index])
    })
}

fn attempt_deadline(overall: Instant, remaining_endpoints: usize) -> Option<Instant> {
    let now = Instant::now();
    let rem = overall.checked_duration_since(now)?;
    if rem.is_zero() {
        return None;
    }
    if remaining_endpoints <= 1 {
        return Some(overall);
    }
    let slice = rem / remaining_endpoints as u32;
    if slice.is_zero() {
        return Some(overall);
    }
    Some(now + slice)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    Https(&'static str),
    FreshCache,
    StaleCache,
}

#[derive(Debug)]
pub struct Resolution {
    pub addresses: Vec<Ipv4Addr>,
    pub ttl_seconds: u32,
    pub source: Source,
}
impl Resolution {
    fn from_answer(a: Answer, source: Source) -> Self {
        Self {
            addresses: a.ips,
            ttl_seconds: a.ttl,
            source,
        }
    }
}

#[cfg(not(windows))]
fn exchange(_: &str, _: &[u8], _: Instant) -> io::Result<(Vec<u8>, u32)> {
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "WinHTTP requires Windows",
    ))
}
#[cfg(windows)]
use winhttp::exchange;

/// L-9 & R3-5: Local worker admission or OS thread-creation failure before any provider was contacted.
#[derive(Debug)]
struct WorkerLimit(Option<String>);
impl std::fmt::Display for WorkerLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            None => f.write_str("DoH worker limit reached"),
            Some(err) => write!(f, "DoH worker thread creation failed: {err}"),
        }
    }
}
impl std::error::Error for WorkerLimit {}
fn is_worker_limit(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<WorkerLimit>())
}

/// Synchronous WinHTTP calls can outlive an individual timeout. Limit both the
/// caller's wait and the number of in-flight workers, including late completions.
#[cfg(test)]
fn bounded<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    bounded_or_stop(deadline, None, work)
}
fn bounded_or_stop<T: Send + 'static>(
    deadline: Instant,
    stop: Option<&AtomicBool>,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    use std::sync::mpsc;
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
        return Err(ErrorKind::Interrupted.into());
    }
    if Instant::now() >= deadline {
        return Err(ErrorKind::TimedOut.into());
    }
    ACTIVE
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < 32).then_some(n + 1)
        })
        .map_err(|_| io::Error::new(ErrorKind::WouldBlock, WorkerLimit(None)))?;
    struct Permit;
    impl Drop for Permit {
        fn drop(&mut self) {
            ACTIVE.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let permit = Permit;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("discordlane-doh".into())
        .stack_size(1024 * 1024)
        .spawn(move || {
            let _guard = permit;
            let _ = tx.send(work());
        })
        .map_err(|e| io::Error::new(ErrorKind::WouldBlock, WorkerLimit(Some(e.to_string()))))?;
    loop {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "DoH resolution budget exhausted",
            ));
        }
        let slice = if stop.is_some() {
            rem.min(Duration::from_millis(50))
        } else {
            rem
        };
        match rx.recv_timeout(slice) {
            Ok(res) => return res,
            Err(mpsc::RecvTimeoutError::Timeout) if stop.is_some() => continue,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "DoH resolution budget exhausted",
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("DoH worker failed"));
            }
        }
    }
}
fn lookup(endpoint: Endpoint, name: &str, deadline: Instant) -> io::Result<Answer> {
    lookup_or_stop(endpoint, name, deadline, None)
}
fn lookup_or_stop(
    endpoint: Endpoint,
    name: &str,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> io::Result<Answer> {
    let name = name.to_owned();
    bounded_or_stop(deadline, stop, move || {
        lookup_sync(endpoint, &name, deadline)
    })
}
fn lookup_sync(endpoint: Endpoint, name: &str, deadline: Instant) -> io::Result<Answer> {
    // HTTP binds each response to its request. The DNS ID is checked as well.
    static NEXT_ID: AtomicU16 = AtomicU16::new(0);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let query = wire::query(name, id)?;
    let (bytes, age) = exchange(endpoint.address, &query, deadline)?;
    let mut answer = wire::parse(&bytes, name, id)?;
    answer.ttl = answer.ttl.saturating_sub(age).min(wire::MAX_TTL);
    Ok(answer)
}

/// Make one live HTTPS request to this endpoint, independent of the cache.
pub fn test_endpoint(endpoint: Endpoint, host: &str) -> io::Result<Resolution> {
    let name = normalize_hostname(host).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    Ok(Resolution::from_answer(
        lookup(endpoint, &name, Instant::now() + TOTAL_BUDGET)?,
        Source::Https(endpoint.address),
    ))
}

/// One resolver owns its optional disk cache until dropped. A cache persistence
/// error is observable independently of a successful live DNS response.
pub struct Resolver {
    cache: Cache,
    /// M-7: Index into `ENDPOINTS` of the origin that answered last.
    preferred: usize,
    pub last_cache_error: Option<io::Error>,
}

impl Resolver {
    pub fn new(cache_file: Option<&Path>) -> io::Result<Self> {
        let (cache, last_cache_error) = match Cache::open(cache_file) {
            Ok(mut cache) => {
                // L-14: A quarantine notice reaches the log through take_cache_error.
                let notice = cache.take_notice();
                (cache, notice)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::PermissionDenied
                        | ErrorKind::NotFound
                        | ErrorKind::ReadOnlyFilesystem
                ) && e.raw_os_error() != Some(32) =>
            {
                let notice = format!("disk cache unavailable ({e}); using memory only");
                (Cache::default(), Some(io::Error::new(e.kind(), notice)))
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            cache,
            preferred: 0,
            last_cache_error,
        })
    }

    pub fn resolve(&mut self, host: &str) -> io::Result<Resolution> {
        let name =
            normalize_hostname(host).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
        let budget = if self.cache.get(&name, now()?, true).is_some() {
            LKG_BUDGET
        } else {
            TOTAL_BUDGET
        };
        let deadline = Instant::now() + budget;
        self.resolve_at(&name, deadline, lookup, now)
    }

    #[cfg(test)]
    fn resolve_with(
        &mut self,
        host: &str,
        mut fetch: impl FnMut(Endpoint, &str) -> io::Result<Answer>,
        clock: impl Fn() -> io::Result<u64>,
    ) -> io::Result<Resolution> {
        self.resolve_at(
            host,
            Instant::now() + TOTAL_BUDGET,
            |ep, n, _| fetch(ep, n),
            clock,
        )
    }

    fn resolve_at(
        &mut self,
        host: &str,
        deadline: Instant,
        mut fetch: impl FnMut(Endpoint, &str, Instant) -> io::Result<Answer>,
        clock: impl Fn() -> io::Result<u64>,
    ) -> io::Result<Resolution> {
        let name =
            normalize_hostname(host).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
        if let Some(answer) = self.cache.get(&name, clock()?, false) {
            return Ok(Resolution::from_answer(answer, Source::FreshCache));
        }
        let mut errors = Vec::new();
        let start_pref = self.preferred % ENDPOINTS.len();
        let mut start_failed_remotely = false;
        // CDX-R2-6 & GEM-R2-1: Slice the overall deadline across remaining endpoints so one
        // blackholed provider cannot starve fallback providers during `discordlane probe` or `install`.
        for (attempt_idx, (index, endpoint)) in endpoint_order(start_pref).enumerate() {
            let Some(ep_deadline) = attempt_deadline(deadline, ENDPOINTS.len() - attempt_idx)
            else {
                errors.push("DoH deadline exceeded".to_owned());
                break;
            };
            match fetch(endpoint, &name, ep_deadline) {
                Ok(answer) => {
                    self.preferred = index;
                    self.last_cache_error = self.cache.put(&name, &answer, clock()?).err();
                    return Ok(Resolution::from_answer(
                        answer,
                        Source::Https(endpoint.address),
                    ));
                }
                Err(e) if wire::is_nxdomain(&e) => {
                    self.last_cache_error = self.cache.forget(&name).err();
                    return Err(e);
                }
                Err(e) => {
                    // R4-7: Only rotate away from the preferred endpoint when IT experienced a
                    // non-admission failure (never for local worker-limit/spawn errors).
                    if index == start_pref && !is_worker_limit(&e) {
                        start_failed_remotely = true;
                    }
                    errors.push(format!("{}: {e}", endpoint.address));
                }
            }
        }
        if start_failed_remotely {
            self.preferred = (start_pref + 1) % ENDPOINTS.len();
        }
        // H3: Preserve authenticated LKG cache on any non-NXDOMAIN failure (e.g., ISP
        // TLS interception or HTTP 4xx/5xx on a resolver) — Discord's own end-to-end
        // TLS still validates the server certificate.
        if let Some(answer) = self.cache.get(&name, clock()?, true) {
            return Ok(Resolution::from_answer(answer, Source::StaleCache));
        }
        Err(io::Error::other(errors.join(", ")))
    }
}

#[derive(Default)]
struct PersistQueue {
    pending: bool,
    shutdown: bool,
}

/// CDX-R1-14: Shared state between `SharedResolver` and its single coalescing disk writer thread.
/// Owned via `Arc<PersistCore>` without back-references to `SharedResolver` so `Drop` joins cleanly.
struct PersistCore {
    inner: Mutex<Resolver>,
    /// L-8: Held only while a cache snapshot is written, never together with a lookup wait.
    disk_io: Mutex<()>,
    queue: Mutex<PersistQueue>,
    cv: Condvar,
}

impl PersistCore {
    fn lock(&self) -> MutexGuard<'_, Resolver> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn drain_disk(&self) {
        let _writer = self.disk_io.lock().unwrap_or_else(|e| e.into_inner());
        while self.lock().cache.is_dirty() {
            let Some(snapshot) = self.lock().cache.snapshot() else {
                return;
            };
            let result = snapshot.write();
            let mut guard = self.lock();
            match result {
                Ok(()) => guard.cache.mark_saved(snapshot.generation),
                Err(e) => {
                    guard.last_cache_error = Some(e);
                    return;
                }
            }
        }
    }

    fn writer_loop(self: Arc<Self>) {
        loop {
            let shutdown = {
                let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                while !q.pending && !q.shutdown {
                    q = self.cv.wait(q).unwrap_or_else(|e| e.into_inner());
                }
                let do_work = q.pending;
                q.pending = false;
                let shut = q.shutdown;
                drop(q);
                if do_work {
                    self.drain_disk();
                }
                shut
            };
            if shutdown {
                if self.lock().cache.is_dirty() {
                    self.drain_disk();
                }
                return;
            }
        }
    }
}

/// Thread-safe resolver wrapper with single-flight deduplication and a short failure
/// cooldown per hostname so outages do not serialize waiting connections (H2).
pub struct SharedResolver {
    persist: Arc<PersistCore>,
    writer: Mutex<Option<JoinHandle<()>>>,
    /// M-7: Index into `ENDPOINTS` of the origin that answered last.
    preferred: AtomicUsize,
    in_flight: Mutex<BTreeSet<String>>,
    failed_until: Mutex<HashMap<String, (Instant, String)>>,
    cv: Condvar,
}

impl Drop for SharedResolver {
    fn drop(&mut self) {
        {
            let mut q = self.persist.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.shutdown = true;
            self.persist.cv.notify_all();
        }
        if let Some(handle) = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl SharedResolver {
    pub fn new(cache_file: Option<&Path>) -> io::Result<Arc<Self>> {
        let resolver = Resolver::new(cache_file)?;
        let has_disk = resolver.cache.has_disk();
        let persist = Arc::new(PersistCore {
            inner: Mutex::new(resolver),
            disk_io: Mutex::new(()),
            queue: Mutex::new(PersistQueue::default()),
            cv: Condvar::new(),
        });
        // CDX-R2-9: Propagate writer thread creation failure rather than silently falling back to
        // synchronous disk I/O on lookup threads.
        let writer = if has_disk {
            let core = Arc::clone(&persist);
            Some(
                std::thread::Builder::new()
                    .name("discordlane-cache-writer".into())
                    .stack_size(256 * 1024)
                    .spawn(move || core.writer_loop())?,
            )
        } else {
            None
        };
        Ok(Arc::new(Self {
            persist,
            writer: Mutex::new(writer),
            preferred: AtomicUsize::new(0),
            in_flight: Mutex::new(BTreeSet::new()),
            failed_until: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Resolver> {
        self.persist.lock()
    }

    /// L-17: Fresh lifetimes stop after one hour even for long TTLs loaded from disk. The
    /// 24-hour stale limit is unchanged.
    fn cached(&self, name: &str, time: u64, allow_stale: bool) -> Option<Answer> {
        self.lock()
            .cache
            .get_capped(name, time, allow_stale, SHARED_MAX_TTL)
    }

    /// L-8, L-10, CDX-R1-14 & CDX-R2-9: Wake the coalescing background writer so neither the
    /// initiating lookup nor concurrent readers ever block on disk `sync_all()`.
    fn schedule_persist(&self) {
        if !self.lock().cache.is_dirty() {
            return;
        }
        let mut q = self.persist.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.pending = true;
        self.persist.cv.notify_one();
    }

    fn remember_failure(&self, name: &str, msg: String) {
        let now = Instant::now();
        let mut map = self.failed_until.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (end, _)| *end > now);
        if map.len() >= MAX_FAILURES
            && !map.contains_key(name)
            && let Some(oldest) = map.iter().min_by_key(|(_, v)| v.0).map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(name.to_owned(), (now + FAILURE_COOLDOWN, msg));
    }
    pub(crate) fn take_cache_error(&self) -> Option<io::Error> {
        self.lock().last_cache_error.take()
    }
    fn cached_or_cooldown(
        &self,
        name: &str,
        clock: &impl Fn() -> io::Result<u64>,
    ) -> Option<io::Result<Resolution>> {
        let time = clock().ok();
        if let Some(answer) = time.and_then(|t| self.cached(name, t, false)) {
            return Some(Ok(Resolution::from_answer(answer, Source::FreshCache)));
        }
        let cooldown = {
            let mut map = self.failed_until.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((until, msg)) = map.get(name) {
                if Instant::now() < *until {
                    Some(msg.clone())
                } else {
                    map.remove(name);
                    None
                }
            } else {
                None
            }
        };
        let err_msg = cooldown?;
        if let Some(answer) = time.and_then(|t| self.cached(name, t, true)) {
            return Some(Ok(Resolution::from_answer(answer, Source::StaleCache)));
        }
        Some(Err(io::Error::other(err_msg)))
    }

    pub fn resolve(&self, host: &str) -> io::Result<Resolution> {
        self.resolve_at_stop(host, lookup, now, None)
    }

    pub(crate) fn resolve_or_stop(&self, host: &str, stop: &AtomicBool) -> io::Result<Resolution> {
        self.resolve_at_stop(
            host,
            |ep, n, dl| lookup_or_stop(ep, n, dl, Some(stop)),
            now,
            Some(stop),
        )
    }

    #[cfg(test)]
    fn resolve_at(
        &self,
        host: &str,
        fetch: impl FnMut(Endpoint, &str, Instant) -> io::Result<Answer>,
        clock: impl Fn() -> io::Result<u64>,
    ) -> io::Result<Resolution> {
        self.resolve_at_stop(host, fetch, clock, None)
    }

    fn resolve_at_stop(
        &self,
        host: &str,
        mut fetch: impl FnMut(Endpoint, &str, Instant) -> io::Result<Answer>,
        clock: impl Fn() -> io::Result<u64>,
        stop: Option<&AtomicBool>,
    ) -> io::Result<Resolution> {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        let name =
            normalize_hostname(host).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;

        if let Some(res) = self.cached_or_cooldown(&name, &clock) {
            return res;
        }

        let stale = self.cached(&name, clock()?, true);
        let deadline = Instant::now()
            + if stale.is_some() {
                LKG_BUDGET
            } else {
                TOTAL_BUDGET
            };
        // Single-flight gate: only one thread resolves a given hostname at a time.
        let mut flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        while flight.contains(&name) {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(ErrorKind::Interrupted.into());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            let slice = if stop.is_some() {
                rem.min(Duration::from_millis(50))
            } else {
                rem
            };
            let (next, wait) = self
                .cv
                .wait_timeout(flight, slice)
                .unwrap_or_else(|e| e.into_inner());
            flight = next;
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(ErrorKind::Interrupted.into());
            }
            if wait.timed_out() && Instant::now() >= deadline {
                drop(flight);
                let fresh = self.cached_or_cooldown(&name, &clock);
                if let Some(res) = fresh {
                    return res;
                }
                return self
                    .cached(&name, clock()?, true)
                    .map(|a| Resolution::from_answer(a, Source::StaleCache))
                    .ok_or_else(|| ErrorKind::TimedOut.into());
            }
            drop(flight);
            if let Some(res) = self.cached_or_cooldown(&name, &clock) {
                return res;
            }
            flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        }
        flight.insert(name.clone());
        drop(flight);

        struct FlightGuard<'a> {
            host: &'a str,
            in_flight: &'a Mutex<BTreeSet<String>>,
            cv: &'a Condvar,
        }
        impl Drop for FlightGuard<'_> {
            fn drop(&mut self) {
                let mut f = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                f.remove(self.host);
                self.cv.notify_all();
            }
        }
        let (result, changed) = {
            let _flight_guard = FlightGuard {
                host: &name,
                in_flight: &self.in_flight,
                cv: &self.cv,
            };
            if let Some(res) = self.cached_or_cooldown(&name, &clock) {
                return res;
            }
            self.fetch_all(&name, deadline, &mut fetch, &clock, stop)
        };
        // Waiters for this name already see the new cache entry; persistence runs asynchronously.
        if changed {
            self.schedule_persist();
        }
        result
    }

    /// Queries the endpoints without holding the resolver mutex, starting with the one that
    /// answered last. Also returns whether the in-memory cache changed.
    fn fetch_all(
        &self,
        name: &str,
        deadline: Instant,
        fetch: &mut impl FnMut(Endpoint, &str, Instant) -> io::Result<Answer>,
        clock: &impl Fn() -> io::Result<u64>,
        stop: Option<&AtomicBool>,
    ) -> (io::Result<Resolution>, bool) {
        let mut errors = Vec::new();
        let mut contacted = false;
        let mut had_worker_limit = false;
        let start_pref = self.preferred.load(Ordering::Relaxed) % ENDPOINTS.len();
        let mut start_failed_remotely = false;
        for (attempt_idx, (index, endpoint)) in endpoint_order(start_pref).enumerate() {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return (Err(ErrorKind::Interrupted.into()), false);
            }
            let Some(ep_deadline) = attempt_deadline(deadline, ENDPOINTS.len() - attempt_idx)
            else {
                errors.push("DoH deadline exceeded".to_owned());
                break;
            };
            match fetch(endpoint, name, ep_deadline) {
                Ok(mut answer) => {
                    answer.ttl = shared_ttl(answer.ttl);
                    self.preferred.store(index, Ordering::Relaxed);
                    self.failed_until
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(name);
                    let changed = clock().is_ok_and(|t| {
                        self.lock().cache.insert(name, &answer, t);
                        true
                    });
                    let source = Source::Https(endpoint.address);
                    return (Ok(Resolution::from_answer(answer, source)), changed);
                }
                Err(e) if wire::is_nxdomain(&e) => {
                    self.lock().cache.remove(name);
                    self.remember_failure(name, e.to_string());
                    return (Err(e), true);
                }
                Err(e)
                    if e.kind() == ErrorKind::Interrupted
                        && stop.is_some_and(|s| s.load(Ordering::Acquire)) =>
                {
                    return (Err(e), false);
                }
                Err(e) => {
                    // L-9, CDX-R1-16 & R4-7: Local worker saturation/spawn failure says nothing about providers.
                    if is_worker_limit(&e) {
                        had_worker_limit = true;
                    } else {
                        contacted = true;
                        if index == start_pref {
                            start_failed_remotely = true;
                        }
                    }
                    errors.push(format!("{}: {e}", endpoint.address));
                }
            }
        }

        // CDX-R1-12 & R4-7: Rotate preference ONLY if the starting preferred endpoint itself
        // experienced a non-admission failure (never if it only hit local worker limits).
        if start_failed_remotely {
            let _ = self.preferred.compare_exchange(
                start_pref,
                (start_pref + 1) % ENDPOINTS.len(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }

        let summary = errors.join(", ");
        if contacted && !had_worker_limit {
            self.remember_failure(name, summary.clone());
        }
        if let Ok(t) = clock()
            && let Some(answer) = self.cached(name, t, true)
        {
            return (
                Ok(Resolution::from_answer(answer, Source::StaleCache)),
                false,
            );
        }
        let kind = if contacted && !had_worker_limit {
            ErrorKind::Other
        } else {
            ErrorKind::WouldBlock
        };
        (Err(io::Error::new(kind, summary)), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primed() -> Resolver {
        let mut r = Resolver::new(None).unwrap();
        r.resolve_with(
            "example.org",
            |_, _| {
                Ok(Answer {
                    ips: vec![Ipv4Addr::new(1, 1, 1, 1)],
                    ttl: 10,
                })
            },
            || Ok(100),
        )
        .unwrap();
        r
    }
    fn discord(ttl: u32) -> Answer {
        Answer {
            ips: vec![Ipv4Addr::new(162, 159, 128, 233)],
            ttl,
        }
    }
    #[test]
    fn fresh_lookup_does_not_access_network() {
        let hit = primed()
            .resolve_with(
                "EXAMPLE.ORG",
                |_, _| panic!("unexpected request"),
                || Ok(109),
            )
            .unwrap();
        assert_eq!(hit.source, Source::FreshCache);
        assert_eq!(hit.ttl_seconds, 1);
    }
    #[test]
    fn fallback_uses_next_https_origin() {
        let mut attempts = 0;
        let mut r = Resolver::new(None).unwrap();
        let res = r
            .resolve_with(
                "example.org",
                |_, _| {
                    attempts += 1;
                    if attempts == 1 {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    Ok(Answer {
                        ips: vec![Ipv4Addr::new(8, 8, 8, 8)],
                        ttl: 20,
                    })
                },
                || Ok(100),
            )
            .unwrap();
        assert_eq!(res.source, Source::Https("1.0.0.1"));
        // M-7: The next stale refresh starts with the origin that answered.
        let mut first = None;
        r.resolve_with(
            "example.org",
            |ep, _| {
                first.get_or_insert(ep.address);
                Ok(discord(20))
            },
            || Ok(121),
        )
        .unwrap();
        assert_eq!(first, Some("1.0.0.1"));
    }
    #[test]
    fn transient_outages_allow_bounded_stale_results_only() {
        let mut r = primed();
        let stale = r
            .resolve_with(
                "example.org",
                |_, _| Err(ErrorKind::TimedOut.into()),
                || Ok(111),
            )
            .unwrap();
        assert_eq!((stale.source, stale.ttl_seconds), (Source::StaleCache, 0));
        assert!(
            r.resolve_with(
                "example.org",
                |_, _| Err(ErrorKind::TimedOut.into()),
                || Ok(86500)
            )
            .is_err()
        );
    }
    #[test]
    fn nxdomain_invalidates_stale_cache_while_resolver_errors_preserve_lkg() {
        // Validated NXDOMAIN must clear stale cache.
        let mut r = primed();
        assert!(
            r.resolve_with(
                "example.org",
                |_, _| Err(io::Error::new(
                    ErrorKind::NotFound,
                    wire::Negative::NxDomain
                )),
                || Ok(111)
            )
            .is_err()
        );
        assert!(
            r.resolve_with(
                "example.org",
                |_, _| Err(ErrorKind::TimedOut.into()),
                || Ok(112)
            )
            .is_err()
        );

        // Non-NXDOMAIN resolver failures (e.g. TLS cert error / 4xx / poison IP) must
        // preserve authenticated LKG stale cache instead of causing a total outage (H3).
        for kind in [ErrorKind::InvalidData, ErrorKind::PermissionDenied] {
            let mut r = primed();
            let res = r
                .resolve_with("example.org", |_, _| Err(kind.into()), || Ok(111))
                .unwrap();
            assert_eq!(res.source, Source::StaleCache);
            assert_eq!(res.addresses, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        }
    }

    #[test]
    fn nodata_and_incomplete_alias_try_next_and_preserve_stale() {
        for n in [0, 1] {
            let mut r = primed();
            let mut calls = 0;
            let a = r
                .resolve_with(
                    "example.org",
                    |_, _| {
                        calls += 1;
                        Err(io::Error::new(
                            ErrorKind::NotFound,
                            if n == 0 {
                                wire::Negative::NoData
                            } else {
                                wire::Negative::IncompleteAlias
                            },
                        ))
                    },
                    || Ok(111),
                )
                .unwrap();
            assert_eq!(calls, ENDPOINTS.len());
            assert_eq!(a.source, Source::StaleCache);
        }
    }
    #[test]
    fn failure_cache_is_bounded_and_purges_expired_entries() {
        let r = SharedResolver::new(None).unwrap();
        for i in 0..MAX_FAILURES + 9 {
            r.remember_failure(&format!("{i}.discord.com"), "error".into())
        }
        assert_eq!(r.failed_until.lock().unwrap().len(), MAX_FAILURES);
        r.failed_until
            .lock()
            .unwrap()
            .insert("old".into(), (Instant::now(), "old".into()));
        r.remember_failure("new", "error".into());
        assert!(!r.failed_until.lock().unwrap().contains_key("old"));
    }
    #[test]
    fn short_shared_ttls_are_never_extended() {
        assert_eq!([0, 1, 10, 60, 3601].map(shared_ttl), [0, 1, 10, 60, 3600]);
    }
    #[test]
    fn disk_failure_switches_to_non_persistent_memory() {
        let dir = crate::test_dir("fallback");
        let r = SharedResolver::new(Some(&dir.join("missing/cache"))).unwrap();
        let notice = r.take_cache_error().unwrap();
        assert_eq!(notice.kind(), ErrorKind::NotFound);
        assert!(notice.to_string().contains("using memory only"));
        assert!(r.take_cache_error().is_none());
        std::fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn deadline_bounds_even_a_slow_synchronous_worker() {
        let timeout = bounded(Instant::now() + Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_millis(150));
            Ok(())
        });
        assert_eq!(timeout.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(
            bounded(Instant::now(), || Ok(())).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
    }

    #[test]
    fn stale_refresh_starts_with_the_endpoint_that_answered_last() {
        let r = SharedResolver::new(None).unwrap();
        let tried = Mutex::new(Vec::new());
        // Only 8.8.8.8 answers, as on a network that blocks Cloudflare.
        let mut fetch = |ep: Endpoint, _: &str, deadline: Instant| {
            tried.lock().unwrap().push((ep.address, deadline));
            if ep.address == "8.8.8.8" {
                Ok(discord(60))
            } else {
                Err(io::Error::from(ErrorKind::TimedOut))
            }
        };
        let cold = r
            .resolve_at("discord.com", &mut fetch, || Ok(1000))
            .unwrap();
        assert_eq!(cold.source, Source::Https("8.8.8.8"));
        let order: Vec<_> = tried.lock().unwrap().drain(..).map(|t| t.0).collect();
        assert_eq!(order, ["1.1.1.1", "1.0.0.1", "8.8.8.8"]);

        let started = Instant::now();
        let refreshed = r
            .resolve_at("discord.com", &mut fetch, || Ok(1061))
            .unwrap();
        assert_eq!(refreshed.source, Source::Https("8.8.8.8"));
        let tried = tried.lock().unwrap();
        assert_eq!(tried.len(), 1, "refresh did not start with 8.8.8.8");
        assert_eq!(tried[0].0, "8.8.8.8");
        // A stale entry exists, so the whole refresh runs within the last-known-good budget.
        assert!(tried[0].1 <= started + LKG_BUDGET + Duration::from_millis(100));
    }

    #[test]
    fn local_worker_saturation_does_not_start_a_failure_cooldown() {
        let r = SharedResolver::new(None).unwrap();
        let busy = r
            .resolve_at(
                "discord.com",
                |_, _, _| Err(io::Error::new(ErrorKind::WouldBlock, WorkerLimit(None))),
                || Ok(1000),
            )
            .unwrap_err();
        assert_eq!(busy.kind(), ErrorKind::WouldBlock);
        assert!(r.failed_until.lock().unwrap().is_empty());
        assert_eq!(r.preferred.load(Ordering::Relaxed), 0);

        // R3-5: OS thread creation failure wrapped as local admission must not rotate preference or set cooldown.
        let spawn_err = r
            .resolve_at(
                "discord.com",
                |_, _, _| {
                    Err(io::Error::new(
                        ErrorKind::WouldBlock,
                        WorkerLimit(Some("resource temporarily unavailable".into())),
                    ))
                },
                || Ok(1000),
            )
            .unwrap_err();
        assert_eq!(spawn_err.kind(), ErrorKind::WouldBlock);
        assert!(
            spawn_err
                .to_string()
                .contains("resource temporarily unavailable")
        );
        assert!(r.failed_until.lock().unwrap().is_empty());
        assert_eq!(r.preferred.load(Ordering::Relaxed), 0);

        let ok = r
            .resolve_at("discord.com", |_, _, _| Ok(discord(60)), || Ok(1000))
            .unwrap();
        assert_eq!(ok.source, Source::Https("1.1.1.1"));

        // A provider SERVFAIL uses the same error kind but still starts the cooldown.
        let servfail = r
            .resolve_at(
                "gateway.discord.gg",
                |_, _, _| Err(io::Error::new(ErrorKind::WouldBlock, "DNS SERVFAIL")),
                || Ok(1000),
            )
            .unwrap_err();
        assert_eq!(servfail.kind(), ErrorKind::Other);
        assert!(
            r.failed_until
                .lock()
                .unwrap()
                .contains_key("gateway.discord.gg")
        );

        // CDX-R1-16: Mixed provider failure + local saturation must NOT start a hostname cooldown.
        let mut n = 0usize;
        let mixed = r
            .resolve_at(
                "cdn.discordapp.com",
                |_, _, _| {
                    n += 1;
                    if n == 1 {
                        Err(io::Error::new(ErrorKind::WouldBlock, "DNS SERVFAIL"))
                    } else {
                        Err(io::Error::new(ErrorKind::WouldBlock, WorkerLimit(None)))
                    }
                },
                || Ok(1000),
            )
            .unwrap_err();
        assert_eq!(mixed.kind(), ErrorKind::WouldBlock);
        assert!(
            !r.failed_until
                .lock()
                .unwrap()
                .contains_key("cdn.discordapp.com")
        );

        // R4-7: If the preferred endpoint hits local WorkerLimit and a LATER endpoint fails remotely,
        // preference must NOT rotate away from the uncontacted preferred endpoint.
        let r2 = SharedResolver::new(None).unwrap();
        let mut idx = 0usize;
        let _ = r2.resolve_at(
            "media.discordapp.net",
            |_, _, _| {
                idx += 1;
                if idx == 1 {
                    Err(io::Error::new(ErrorKind::WouldBlock, WorkerLimit(None)))
                } else {
                    Err(io::Error::from(ErrorKind::TimedOut))
                }
            },
            || Ok(1000),
        );
        assert_eq!(r2.preferred.load(Ordering::Relaxed), 0);

        // Ordinary Resolver must also avoid rotating on local WorkerLimit failures.
        let mut ord = Resolver::new(None).unwrap();
        let _ = ord.resolve_with(
            "media.discordapp.net",
            |_, _| Err(io::Error::new(ErrorKind::WouldBlock, WorkerLimit(None))),
            || Ok(1000),
        );
        assert_eq!(ord.preferred, 0);
    }

    #[test]
    fn dead_preferred_endpoint_cannot_monopolize_stale_refresh_budget() {
        let dir = crate::test_dir("pref-rotate");
        let path = dir.join("lkg");
        let saved = now().unwrap() - 120;
        std::fs::write(
            &path,
            format!("discordlane-doh-cache-v1\ndiscord.com\t{saved}\t60\t162.159.128.233\n"),
        )
        .unwrap();
        let r = SharedResolver::new(Some(&path)).unwrap();
        let mut seen = Vec::new();
        // M-2: First four endpoints (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4) ACTUALLY sleep until
        // their full per-attempt deadline; Quad9 (9.9.9.9, endpoint #5) must STILL receive a
        // viable slice within the 3-second LKG_BUDGET and refresh successfully.
        let refreshed = r
            .resolve_at(
                "discord.com",
                |ep, _, ep_deadline| {
                    seen.push(ep.address);
                    let wait = ep_deadline.saturating_duration_since(Instant::now());
                    if ep.address == "9.9.9.9" {
                        assert!(
                            wait >= Duration::from_millis(200),
                            "5th endpoint starved: {wait:?}"
                        );
                        return Ok(discord(60));
                    }
                    assert!(
                        wait <= Duration::from_millis(700),
                        "per-attempt LKG slice too large for {}: {wait:?}",
                        ep.address
                    );
                    std::thread::sleep(wait);
                    Err(io::Error::from(ErrorKind::TimedOut))
                },
                || Ok(saved + 120),
            )
            .unwrap();
        assert_eq!(refreshed.source, Source::Https("9.9.9.9"));
        assert_eq!(
            seen,
            ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]
        );

        // If the preferred endpoint (index 4) then fails completely on all origins, preference wraps to 0.
        let _ = r.resolve_at(
            "discord.com",
            |_, _, _| Err(io::Error::from(ErrorKind::TimedOut)),
            || Ok(saved + 300),
        );
        assert_eq!(r.preferred.load(Ordering::Relaxed), 0);
        drop(r);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disk_loaded_long_ttl_is_fresh_for_one_hour_only() {
        let dir = crate::test_dir("ttl");
        let path = dir.join("lkg");
        let saved = now().unwrap() - 3601;
        let row = format!("discordlane-doh-cache-v1\nexample.org\t{saved}\t7200\t1.1.1.1\n");
        std::fs::write(&path, row).unwrap();
        let r = SharedResolver::new(Some(&path)).unwrap();
        assert!(r.take_cache_error().is_none());
        assert_eq!(
            r.cached("example.org", saved + 10, false).unwrap().ttl,
            3590
        );
        assert!(r.cached("example.org", saved + 3600, false).is_none());
        // Uncapped, the entry would still be fresh for another hour.
        let raw = r.lock().cache.get("example.org", saved + 3601, false);
        assert_eq!(raw.unwrap().ttl, 3599);

        let mut calls = 0;
        let stale = r
            .resolve_at(
                "example.org",
                |_, _, _| {
                    calls += 1;
                    Err(ErrorKind::TimedOut.into())
                },
                || Ok(saved + 3601),
            )
            .unwrap();
        assert_eq!((stale.source, stale.ttl_seconds), (Source::StaleCache, 0));
        assert_eq!(calls, ENDPOINTS.len());
        drop(r);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lookups_never_wait_for_a_cache_file_write() {
        let dir = crate::test_dir("persist");
        let path = dir.join("lkg");
        let r = SharedResolver::new(Some(&path)).unwrap();
        r.lock().cache.insert("discord.com", &discord(60), 1000);
        let writer = r.persist.disk_io.lock().unwrap(); // A slow sync_all is in progress.
        std::thread::scope(|s| {
            let job = s.spawn(|| {
                let hit = r.resolve_at("discord.com", |_, _, _| unreachable!(), || Ok(1001));
                let miss =
                    r.resolve_at("cdn.discordapp.com", |_, _, _| Ok(discord(60)), || Ok(1001));
                (hit, miss)
            });
            let started = Instant::now();
            while !job.is_finished() {
                assert!(started.elapsed() < Duration::from_secs(5), "lookup blocked");
                std::thread::sleep(Duration::from_millis(5));
            }
            let (hit, miss) = job.join().unwrap();
            assert_eq!(hit.unwrap().source, Source::FreshCache);
            assert_eq!(miss.unwrap().source, Source::Https("1.1.1.1"));
        });
        // CDX-R1-14: Even the initiating miss returned immediately; releasing disk_io lets the
        // coalescing background writer drain all pending changes without blocking any caller.
        assert!(r.lock().cache.is_dirty());
        drop(writer);
        let deadline = Instant::now() + Duration::from_secs(5);
        while r.lock().cache.is_dirty() {
            assert!(Instant::now() < deadline, "background writer did not flush");
            std::thread::sleep(Duration::from_millis(10));
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("discord.com\t1000") && text.contains("cdn.discordapp.com\t1001"));
        drop(r);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ordinary_resolver_slices_budget_so_slow_first_endpoint_cannot_starve_fallback() {
        let mut r = Resolver::new(None).unwrap();
        let overall = Instant::now() + TOTAL_BUDGET;
        let mut seen = Vec::new();
        let res = r
            .resolve_at(
                "discord.com",
                overall,
                |ep, _, ep_deadline| {
                    seen.push(ep.address);
                    if ep.address == "1.1.1.1" {
                        // First endpoint must receive strictly less than the full TOTAL_BUDGET.
                        let slice = ep_deadline.saturating_duration_since(Instant::now());
                        assert!(
                            slice <= Duration::from_secs(3),
                            "first attempt slice too large: {slice:?}"
                        );
                        return Err(io::Error::from(ErrorKind::TimedOut));
                    }
                    assert!(ep_deadline <= overall);
                    Ok(discord(60))
                },
                || Ok(1000),
            )
            .unwrap();
        assert_eq!(res.source, Source::Https("1.0.0.1"));
        assert_eq!(seen, ["1.1.1.1", "1.0.0.1"]);
    }
}
