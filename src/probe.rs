//! Read-only ServerHello comparison. All modes for a host use the same DoH answer.
use crate::config::{BETA_HOSTS, DomainPolicy, SplitModeSelection};
use crate::doh::SharedResolver;
use crate::tls::{
    MAX_TLS_RECORD_PAYLOAD, SplitMode, build_synthetic_client_hello, deadline_reader,
    read_client_hello, wrap_tls_record, write_split_client_hello,
};
use crate::{safe_eprintln, safe_println};
use std::io::{self, Cursor, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CORE_HOSTS: &[&str] = &["discord.com", "updates.discord.com", "gateway.discord.gg"];
const MEDIA_HOSTS: &[&str] = &["cdn.discordapp.com", "media.discordapp.net"];
const NO_SPLIT: &str = "Hiçbir bölme modu tüm hedeflerde çalışmadı. / No split mode passed every target.\nYerel bir SOCKS5 tüneliyle deneyin / Try a local SOCKS5 tunnel: discordlane run --upstream-socks5 127.0.0.1:10808\nVeya ISS adınızı ve 'discordlane probe' çıktısını bildirin. / Or report your ISP and 'discordlane probe' output.";

const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
fn read_server_hello(mut reader: impl Read) -> io::Result<()> {
    let invalid = || io::Error::new(ErrorKind::InvalidData, "expected a TLS ServerHello");
    let mut msg = Vec::new();
    loop {
        let mut header = [0; 5];
        reader.read_exact(&mut header)?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[..3] != [0x16, 3, 3] || !(1..=MAX_TLS_RECORD_PAYLOAD).contains(&len) {
            return Err(invalid());
        }
        let offset = msg.len();
        msg.resize(offset + len, 0);
        reader.read_exact(&mut msg[offset..])?;
        if msg.len() < 4 {
            continue;
        }
        let body_len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
        if msg[0] != 2 || !(40..=65535).contains(&body_len) {
            return Err(invalid());
        }
        if msg.len() > 4 + body_len {
            return Err(invalid());
        }
        if msg.len() == 4 + body_len {
            let body = &msg[4..4 + body_len];
            let session_len = body[34] as usize;
            let tail = body.get(35 + session_len..).ok_or_else(invalid)?;
            // legacy_version, selected TLS 1.3 cipher, null compression, extension vector length.
            if body[..2] != [3, 3]
                || body.get(35..35 + session_len) != Some(crate::tls::PROBE_SESSION_ID.as_slice())
                || tail.len() < 5
                || !matches!(tail[..3], [0x13, 1..=3, 0])
                || u16::from_be_bytes([tail[3], tail[4]]) as usize != tail.len() - 5
            {
                return Err(invalid());
            }
            if body[2..34] == RETRY_RANDOM {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "HelloRetryRequest, not a completed ServerHello",
                ));
            }
            let mut exts = &tail[5..];
            let (mut version, mut share) = (false, false);
            while !exts.is_empty() {
                let h = exts.get(..4).ok_or_else(invalid)?;
                let n = u16::from_be_bytes([h[2], h[3]]) as usize;
                let data = exts.get(4..4 + n).ok_or_else(invalid)?;
                match u16::from_be_bytes([h[0], h[1]]) {
                    43 if !version && data == [3, 4] => version = true,
                    51 if !share
                        && n == 36
                        && data[..4] == [0, 29, 0, 32]
                        && data[4..].iter().any(|v| *v != 0) =>
                    {
                        share = true
                    }
                    _ => return Err(invalid()),
                }
                exts = &exts[4 + n..];
            }
            if !version || !share {
                return Err(invalid());
            }
            return Ok(());
        }
    }
}

fn probe_handshake(
    addrs: &[SocketAddr],
    host: &str,
    mode: Option<SplitMode>,
) -> io::Result<(u64, SocketAddr)> {
    let wire = wrap_tls_record([3, 1], &build_synthetic_client_hello(host, 1450)?);
    let frame = read_client_hello(&mut Cursor::new(&wire))?;
    let started = Instant::now();
    let mut stream = crate::forwarder::dial_candidates(addrs.iter().copied())?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    stream.set_nodelay(true)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    stream.set_write_timeout(Some(remaining))?;
    match mode {
        Some(split) => write_split_client_hello(&mut stream, &frame, split)?,
        None => stream.write_all(&wire)?,
    }
    read_server_hello(deadline_reader(&mut stream, deadline))?;
    Ok((started.elapsed().as_millis() as u64, stream.peer_addr()?))
}

struct Measurements {
    times: Vec<io::Result<(u64, SocketAddr)>>,
    worker_error: bool,
}

struct HostReport<'a> {
    host: &'a str,
    result: io::Result<Measurements>,
    worker_error: bool,
}

struct Report<'a> {
    modes: Vec<Option<SplitMode>>,
    hosts: Vec<HostReport<'a>>,
}

impl Report<'_> {
    fn has_worker_error(&self) -> bool {
        self.hosts.iter().any(|h| h.worker_error)
    }
}

fn measure_host(host: &str, addr: &[SocketAddr], modes: &[Option<SplitMode>]) -> Measurements {
    // Always complete this host's plain baseline before starting its split trials.
    // R5-8: Use fallible `Builder::spawn_scoped` so OS thread-creation failures degrade to probe
    // errors instead of panicking and mark the report incomplete.
    let mut times = vec![probe_handshake(addr, host, None)];
    let mut worker_error = false;
    thread::scope(|scope| {
        let jobs: Vec<_> = modes[1..]
            .iter()
            .map(|&mode| {
                thread::Builder::new()
                    .spawn_scoped(scope, move || probe_handshake(addr, host, mode))
            })
            .collect();
        times.extend(jobs.into_iter().map(|job| match job {
            Ok(handle) => match handle.join() {
                Ok(res) => res,
                Err(_) => {
                    worker_error = true;
                    Err(io::Error::other("TLS probe worker failed"))
                }
            },
            Err(e) => {
                worker_error = true;
                Err(io::Error::new(
                    e.kind(),
                    format!("TLS probe worker spawn failed: {e}"),
                ))
            }
        }));
    });
    Measurements {
        times,
        worker_error,
    }
}

fn compare<'a>(
    hosts: &[&'a str],
    selection: SplitModeSelection,
    resolve: impl Fn(&str) -> io::Result<Vec<SocketAddr>> + Sync,
) -> Report<'a> {
    let mut modes = vec![None];
    match selection {
        SplitModeSelection::Auto => modes.extend(SplitMode::ALL.map(Some)),
        SplitModeSelection::Fixed(mode) => modes.push(Some(mode)),
    }
    let hosts = thread::scope(|scope| {
        let jobs: Vec<_> = hosts
            .iter()
            .map(|&host| {
                let resolve = &resolve;
                let modes = &modes;
                (
                    host,
                    thread::Builder::new().spawn_scoped(scope, move || {
                        resolve(host).map(|addr| measure_host(host, &addr, modes))
                    }),
                )
            })
            .collect();
        jobs.into_iter()
            .map(|(host, job)| {
                let (result, worker_error) = match job {
                    Ok(handle) => match handle.join() {
                        Ok(res) => {
                            let inner_err = res.as_ref().is_ok_and(|m| m.worker_error);
                            (res, inner_err)
                        }
                        Err(_) => (Err(io::Error::other("host probe worker failed")), true),
                    },
                    Err(e) => (
                        Err(io::Error::new(
                            e.kind(),
                            format!("host probe worker spawn failed: {e}"),
                        )),
                        true,
                    ),
                };
                HostReport {
                    host,
                    result,
                    worker_error,
                }
            })
            .collect()
    });
    Report { modes, hosts }
}

fn resolve_with_shared(resolver: &SharedResolver, host: &str) -> io::Result<Vec<SocketAddr>> {
    Ok(resolver
        .resolve(host)?
        .addresses
        .into_iter()
        .map(|ip| (ip, 443).into())
        .collect())
}

struct ModeStats {
    mode: Option<SplitMode>,
    passed: usize,
    twice_median_ms: u64,
    sum_ms: u64,
}

impl ModeStats {
    fn from_times(mode: Option<SplitMode>, mut times: Vec<u64>) -> Self {
        times.sort_unstable();
        let passed = times.len();
        let twice_median_ms = if passed == 0 {
            0
        } else {
            times[(passed - 1) / 2] + times[passed / 2]
        };
        Self {
            mode,
            passed,
            twice_median_ms,
            sum_ms: times.iter().sum(),
        }
    }
}

fn best_split(stats: &[ModeStats], total: usize) -> Option<SplitMode> {
    // All qualifying modes have the same sample count. Comparing sums compares means.
    stats
        .iter()
        .filter(|s| total > 0 && s.passed == total && s.mode.is_some())
        .min_by_key(|s| (s.twice_median_ms, s.sum_ms))
        .and_then(|s| s.mode)
}

impl Report<'_> {
    fn summaries(&self) -> Vec<ModeStats> {
        self.summaries_for(self.hosts.len())
    }
    fn summaries_for(&self, count: usize) -> Vec<ModeStats> {
        self.modes
            .iter()
            .enumerate()
            .map(|(i, &mode)| {
                let times = self
                    .hosts
                    .iter()
                    .take(count)
                    .filter_map(|h| Some(h.result.as_ref().ok()?.times[i].as_ref().ok()?.0))
                    .collect();
                ModeStats::from_times(mode, times)
            })
            .collect()
    }

    fn print(&self, stats: &[ModeStats]) {
        safe_println!("TLS ServerHello probe (one DoH lookup per host)");
        for host in &self.hosts {
            match &host.result {
                Ok(m) => {
                    safe_println!("  {}", host.host);
                    for (&mode, result) in self.modes.iter().zip(&m.times) {
                        let name = mode.map_or("plain", SplitMode::as_str);
                        match result {
                            Ok((ms, addr)) => safe_println!("    {name:<12} OK ({ms} ms, {addr})"),
                            Err(e) => safe_println!("    {name:<12} FAIL ({e})"),
                        }
                    }
                }
                Err(e) => safe_println!("  {}: lookup/probe failed ({e})", host.host),
            }
        }
        safe_println!(
            "\n{:<14} {:>8} {:>10} {:>10}",
            "Mode",
            "Passed",
            "Median ms",
            "Avg ms"
        );
        for s in stats {
            let name = s.mode.map_or("plain", SplitMode::as_str);
            let count = format!("{}/{}", s.passed, self.hosts.len());
            if s.passed == 0 {
                safe_println!("{name:<14} {count:>8} {:>10} {:>10}", "-", "-");
            } else {
                safe_println!(
                    "{name:<14} {count:>8} {:>10.1} {:>10.1}",
                    s.twice_median_ms as f64 / 2.0,
                    s.sum_ms as f64 / s.passed as f64
                );
            }
        }
    }
}

fn select_from_report(report: &Report<'_>, stats: &[ModeStats]) -> io::Result<SplitMode> {
    if report.has_worker_error() {
        return Err(io::Error::other(
            "TLS probe incomplete: one or more probe worker threads failed",
        ));
    }
    best_split(stats, report.hosts.len()).ok_or_else(|| {
        if stats[0].passed == report.hosts.len() {
            io::Error::other(format!(
                "Normal TLS tüm temel hedeflerde çalışıyor / Plain TLS already works on all core hosts.\n{NO_SPLIT}"
            ))
        } else {
            io::Error::other(NO_SPLIT)
        }
    })
}

/// Called before starting listeners or making any installation changes.
pub fn resolve_selection(selection: SplitModeSelection) -> io::Result<SplitMode> {
    if let SplitModeSelection::Fixed(mode) = selection {
        return Ok(mode);
    }
    let resolver = SharedResolver::new(None)?;
    let report = compare(CORE_HOSTS, selection, |host| {
        resolve_with_shared(&resolver, host)
    });
    let stats = report.summaries();
    report.print(&stats);
    let mode = select_from_report(&report, &stats)?;
    safe_println!("Recommended mode for your ISP: {}", mode.as_str());
    Ok(mode)
}

fn conclusion(selection: SplitModeSelection, stats: &[ModeStats], total: usize) -> (bool, String) {
    let best = best_split(stats, total);
    let plain_ok = total > 0 && stats[0].passed == total;
    match (plain_ok, best, selection) {
        (true, None, SplitModeSelection::Fixed(mode)) => (
            false,
            format!(
                "Plain TLS works on every tested host. Requested mode {} failed.",
                mode.as_str()
            ),
        ),
        (true, _, _) => (true, "Plain TLS already works on every tested host.".into()),
        (false, Some(mode), _) => (
            true,
            format!("Recommended mode for your ISP: {}", mode.as_str()),
        ),
        (false, None, SplitModeSelection::Fixed(mode)) => (
            false,
            format!(
                "{} did not pass every host. Run 'discordlane probe' to compare all four modes.",
                mode.as_str()
            ),
        ),
        (false, None, SplitModeSelection::Auto) => (false, NO_SPLIT.into()),
    }
}

fn evaluate_probe_report(
    report: &Report<'_>,
    selection: SplitModeSelection,
    core_count: usize,
) -> bool {
    let stats = report.summaries();
    report.print(&stats);
    if report.has_worker_error() {
        safe_eprintln!("Probe incomplete: one or more worker threads failed.");
        return false;
    }
    let (ok, message) = conclusion(selection, &stats, report.hosts.len());
    let eligible = best_split(&report.summaries_for(core_count), core_count);
    safe_println!(
        "General reachability ({} targets): {message}",
        report.hosts.len()
    );
    match eligible {
        Some(mode) => safe_println!(
            "Installation suitability (3 core targets): PASS ({})",
            mode.as_str()
        ),
        None => {
            safe_println!("Installation suitability (3 core targets): FAIL (no common split mode)")
        }
    }
    ok && eligible.is_some()
}

pub fn run_probe(policy: DomainPolicy, selection: SplitModeSelection) -> bool {
    let mut hosts = CORE_HOSTS.to_vec();
    hosts.extend_from_slice(MEDIA_HOSTS);
    if policy.include_beta {
        hosts.extend_from_slice(BETA_HOSTS);
    }
    let resolver = match SharedResolver::new(None) {
        Ok(r) => r,
        Err(e) => {
            safe_eprintln!("DoH resolver initialization failed: {e}");
            return false;
        }
    };
    let report = compare(&hosts, selection, |host| {
        resolve_with_shared(&resolver, host)
    });
    evaluate_probe_report(&report, selection, CORE_HOSTS.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn server_hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x22; 32]);
        body.push(32);
        body.extend_from_slice(&[0x11; 32]);
        body.extend_from_slice(&[
            0x13, 1, 0, 0, 46, 0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32,
        ]);
        body.extend_from_slice(&[0x12; 32]);
        let mut handshake = vec![2, 0, 0, body.len() as u8];
        handshake.extend(body);
        handshake
    }

    #[test]
    fn counts_complete_server_hellos_including_fragmented_records() {
        let hs = server_hello();
        let mut wire = wrap_tls_record([3, 3], &hs[..2]);
        wire.extend(wrap_tls_record([3, 3], &hs[2..]));
        read_server_hello(wire.as_slice()).unwrap();
        wire.pop();
        assert!(read_server_hello(wire.as_slice()).is_err());
        for bad in [
            &[0x15, 3, 3, 0, 2, 2, 40][..],
            b"HTTP/1.1",
            &[0x16, 3, 3, 0, 1, 2],
        ] {
            assert!(read_server_hello(bad).is_err());
        }
    }

    #[test]
    fn ranks_complete_modes_by_median_then_mean_then_priority() {
        let stats = |plain, mid, two, first, multi| {
            [
                None,
                Some(SplitMode::MidSni),
                Some(SplitMode::TwoWrites),
                Some(SplitMode::FirstByte),
                Some(SplitMode::MultiRecord),
            ]
            .into_iter()
            .zip([plain, mid, two, first, multi])
            .map(|(mode, times)| ModeStats::from_times(mode, times))
            .collect::<Vec<_>>()
        };
        let rows = stats(
            vec![0; 3],
            vec![1; 2],
            vec![5, 5, 12],
            vec![2, 5, 6],
            vec![1, 6, 1],
        );
        assert_eq!(best_split(&rows, 3), Some(SplitMode::MultiRecord));
        assert_eq!(best_split(&rows[..4], 3), Some(SplitMode::FirstByte));
        assert_eq!(best_split(&rows[..2], 3), None);
        let tied = stats(vec![], vec![1, 4], vec![2, 3], vec![1, 4], vec![2, 3]);
        assert_eq!(tied[1].twice_median_ms, 5);
        assert_eq!(best_split(&tied, 2), Some(SplitMode::MidSni));
        assert_eq!(best_split(&tied, 0), None);
        assert_eq!(
            resolve_selection(SplitModeSelection::Fixed(SplitMode::TwoWrites)).unwrap(),
            SplitMode::TwoWrites
        );
    }

    #[test]
    fn probe_verdict_distinguishes_plain_success_targeted_failure_and_no_winner() {
        let mode = SplitMode::MidSni;
        let mut stats = [
            ModeStats::from_times(None, vec![5]),
            ModeStats::from_times(Some(mode), vec![]),
        ];
        assert!(conclusion(SplitModeSelection::Auto, &stats, 1).0);
        assert!(!conclusion(SplitModeSelection::Fixed(mode), &stats, 1).0);
        stats[0] = ModeStats::from_times(None, vec![]);
        assert_eq!(
            conclusion(SplitModeSelection::Auto, &stats, 1),
            (false, NO_SPLIT.into())
        );
        stats[1] = ModeStats::from_times(Some(mode), vec![8]);
        assert_eq!(
            conclusion(SplitModeSelection::Auto, &stats, 1),
            (true, "Recommended mode for your ISP: mid-sni".into())
        );
    }

    #[test]
    fn loopback_probe_resolves_once_and_exercises_plain_then_all_splits() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let srv_done = std::sync::Arc::clone(&done);
        let server = thread::spawn(move || {
            let mut first_lengths = Vec::new();
            let accept_deadline = Instant::now() + Duration::from_secs(5);
            for index in 0..5 {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((s, _)) => {
                            s.set_nonblocking(false).unwrap();
                            break s;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            assert!(
                                !srv_done.load(Ordering::Acquire)
                                    && Instant::now() < accept_deadline,
                                "mock probe server timed out waiting for connection #{index}"
                            );
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => panic!("mock probe server accept error: {e}"),
                    }
                };
                stream.set_read_timeout(Some(PROBE_TIMEOUT)).unwrap();
                let mut header = [0; 5];
                stream.read_exact(&mut header).unwrap();
                let first_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let frame = read_client_hello(&mut Cursor::new(header).chain(&mut stream)).unwrap();
                assert_eq!(frame.sni, "discord.com");
                if index == 0 {
                    assert_eq!(first_len, frame.handshake.len());
                    stream.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).unwrap();
                } else {
                    first_lengths.push(first_len);
                    stream
                        .write_all(&wrap_tls_record([3, 3], &server_hello()))
                        .unwrap();
                }
            }
            first_lengths.sort_unstable();
            assert_eq!(first_lengths[0], 1);
            assert!(first_lengths[1] < first_lengths[2]);
            assert_eq!(first_lengths[2], first_lengths[3]);
        });
        let lookups = AtomicUsize::new(0);
        let report = compare(
            &["discord.com", "updates.discord.com"],
            SplitModeSelection::Auto,
            |host| {
                lookups.fetch_add(1, Ordering::Relaxed);
                if host == "discord.com" {
                    Ok(vec![addr])
                } else {
                    Err(io::Error::other("offline test"))
                }
            },
        );
        done.store(true, Ordering::Release);
        server.join().unwrap();
        assert_eq!(lookups.load(Ordering::Relaxed), 2);
        let stats = report.summaries();
        report.print(&stats);
        assert_eq!(stats.len(), 5);
        assert_eq!(stats[0].passed, 0);
        assert!(stats[1..].iter().all(|s| s.passed == 1));
        assert_eq!(best_split(&stats, report.hosts.len()), None);
    }

    #[test]
    fn rejects_wrong_session_version_key_and_retry() {
        let good = server_hello();
        for pos in [39, 76 + 5, 76 + 6 + 5, 76 + 6 + 7] {
            let mut hs = good.clone();
            hs[pos] ^= 1;
            assert!(
                read_server_hello(wrap_tls_record([3, 3], &hs).as_slice()).is_err(),
                "offset {pos}"
            );
        }
        let mut retry = good.clone();
        retry[6..38].copy_from_slice(&RETRY_RANDOM);
        assert!(
            read_server_hello(wrap_tls_record([3, 3], &retry).as_slice())
                .unwrap_err()
                .to_string()
                .contains("HelloRetryRequest")
        );
        let mut missing = good[..82].to_vec();
        missing[3] = 78;
        missing[75] = 6;
        assert!(read_server_hello(wrap_tls_record([3, 3], &missing).as_slice()).is_err());
    }
    #[test]
    fn core_suitability_is_distinct_from_media_and_plain_tls() {
        let a = SocketAddr::from(([127, 0, 0, 1], 0));
        let report = Report {
            modes: vec![None, Some(SplitMode::MidSni)],
            hosts: (0..4)
                .map(|i| HostReport {
                    host: "discord.com",
                    result: Ok(Measurements {
                        times: vec![
                            Ok((1, a)),
                            if i < 3 {
                                Ok((2, a))
                            } else {
                                Err(ErrorKind::TimedOut.into())
                            },
                        ],
                        worker_error: false,
                    }),
                    worker_error: false,
                })
                .collect(),
        };
        assert_eq!(
            best_split(&report.summaries_for(3), 3),
            Some(SplitMode::MidSni)
        );
        assert!(best_split(&report.summaries(), 4).is_none());
    }

    #[test]
    fn worker_creation_failure_never_reports_probe_or_selection_success() {
        let a = SocketAddr::from(([127, 0, 0, 1], 0));
        let make_report = |worker_error: bool| Report {
            modes: vec![None, Some(SplitMode::MidSni), Some(SplitMode::TwoWrites)],
            hosts: (0..3)
                .map(|i| HostReport {
                    host: "discord.com",
                    result: Ok(Measurements {
                        times: vec![
                            Err(ErrorKind::ConnectionReset.into()),
                            Ok((12, a)),
                            if worker_error && i == 2 {
                                Err(io::Error::other("TLS probe worker spawn failed"))
                            } else {
                                Ok((18, a))
                            },
                        ],
                        worker_error: worker_error && i == 2,
                    }),
                    worker_error: worker_error && i == 2,
                })
                .collect(),
        };

        let broken = make_report(true);
        assert!(select_from_report(&broken, &broken.summaries()).is_err());
        assert!(!evaluate_probe_report(&broken, SplitModeSelection::Auto, 3));

        let healthy = make_report(false);
        assert_eq!(
            select_from_report(&healthy, &healthy.summaries()).unwrap(),
            SplitMode::MidSni
        );
        assert!(evaluate_probe_report(&healthy, SplitModeSelection::Auto, 3));
    }
    #[test]
    fn shared_dialer_uses_first_reachable_loopback_candidate() {
        let open = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad = closed.local_addr().unwrap();
        drop(closed);
        let good = open.local_addr().unwrap();
        let s = crate::forwarder::dial_candidates([bad, good]).unwrap();
        assert_eq!(s.peer_addr().unwrap(), good);
    }
}
