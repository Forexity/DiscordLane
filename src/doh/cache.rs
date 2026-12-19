use super::wire::{Answer, MAX_TTL, invalid, public_address};
use crate::config::normalize_hostname;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAGIC: &str = "discordlane-doh-cache-v1";
const MAX_ENTRIES: usize = 256;
const MAX_FILE: u64 = 256 * 1024;
const MAX_IPS: usize = 32;
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

pub(super) fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(io::Error::other)
}
struct Entry {
    saved: u64,
    answer: Answer,
}

#[derive(Default)]
pub(super) struct Cache {
    entries: BTreeMap<String, Entry>,
    disk: Option<(PathBuf, File)>,
    /// L-10: Every in-memory change bumps `generation`. `saved` is the last generation that
    /// reached disk through an atomic rename, so the two differ after a failed write.
    generation: u64,
    saved: u64,
    /// L-14: A startup notice, such as a quarantined file, for the caller's log.
    notice: Option<io::Error>,
}

/// L-8: Cache contents serialized under the owner's lock and written after releasing it.
pub(super) struct Snapshot {
    path: PathBuf,
    text: String,
    pub generation: u64,
}

impl Snapshot {
    /// Atomically replaces the cache file. After a failure the cache stays dirty.
    pub fn write(&self) -> io::Result<()> {
        let temp = sibling(
            &self.path,
            &format!(
                ".tmp-{}-{}",
                std::process::id(),
                TEMP_ID.fetch_add(1, Ordering::Relaxed)
            ),
        )?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let result = (|| {
            file.write_all(self.text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            replace(&temp, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}

/// L-10: A scanner or backup tool may briefly hold the old file without delete sharing.
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => {
            std::thread::sleep(Duration::from_millis(50));
            fs::rename(from, to)
        }
        result => result,
    }
}

/// M9-2, M10-1 & M10-2: Append a single literal path segment without allowing `PathBuf::push`
/// to reinterpret single-letter NTFS ADS names (such as `x::$DATA` or `c:probe.lock`) as a
/// Windows drive prefix, while preserving bare drive-relative prefixes (`C:` + `state.lock` ->
/// `C:state.lock`).
pub(crate) fn append_literal_segment(path: &mut PathBuf, seg: &std::ffi::OsStr) {
    let mut raw = path.as_os_str().to_os_string();
    let needs_sep = {
        let s = raw.to_string_lossy();
        let bare_drive = cfg!(windows)
            && s.len() == 2
            && s.as_bytes()[0].is_ascii_alphabetic()
            && s.as_bytes()[1] == b':';
        !s.is_empty() && !s.ends_with('\\') && !s.ends_with('/') && !bare_drive
    };
    if needs_sep {
        raw.push(std::path::MAIN_SEPARATOR_STR);
    }
    raw.push(seg);
    *path = PathBuf::from(raw);
}

/// Shared cache sibling path constructor used by both `doh::cache` and `forwarder` collision
/// detection so lock, snapshot temp, backup, and quarantine paths always agree exactly.
pub(crate) fn sibling(path: &Path, suffix: &str) -> io::Result<PathBuf> {
    let mut name = path
        .file_name()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "expected cache filename"))?
        .to_os_string();
    name.push(suffix);
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let mut out = parent.to_path_buf();
            append_literal_segment(&mut out, &name);
            Ok(out)
        }
        _ => Ok(PathBuf::from(name)),
    }
}

impl Cache {
    pub fn open(path: Option<&Path>) -> io::Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        // A stable sibling lock survives snapshot replacement. The OS releases
        // the lock on process exit. Never remove an active writer's lock inode.
        let mut options = OpenOptions::new();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options
                .share_mode(3)
                .custom_flags(crate::win32::files::NO_FOLLOW);
        }
        let lock = options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(sibling(path, ".lock")?)?;
        #[cfg(windows)]
        crate::win32::files::identity(&lock, false)?;
        lock.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => io::Error::new(
                ErrorKind::WouldBlock,
                "another resolver holds the persistent cache lock",
            ),
            std::fs::TryLockError::Error(e) => e,
        })?;
        let mut cache = Self {
            disk: Some((path.to_owned(), lock)),
            ..Self::default()
        };
        let mut input = OpenOptions::new();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            input.custom_flags(crate::win32::files::NO_FOLLOW);
        }
        let file = match input.read(true).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(cache),
            Err(e) => return Err(e),
        };
        #[cfg(windows)]
        crate::win32::files::identity(&file, false)?;
        let mut text = String::new();
        let read_res = file.take(MAX_FILE + 1).read_to_string(&mut text);
        let parse_res = match read_res {
            Ok(_) if text.len() as u64 > MAX_FILE => Err(invalid("oversized cache")),
            Ok(_) => cache.decode(&text, now()?),
            Err(e) => Err(e),
        };
        if let Err(e) = parse_res {
            if e.kind() != ErrorKind::InvalidData {
                return Err(e);
            }
            // H4 & CDX-R1-15: Never let a corrupt cache (or a scanner blocking its quarantine rename)
            // prevent service startup, and never delete a previous `.corrupt` before rename succeeds.
            cache.entries.clear();
            let quarantine_err = match sibling(path, ".corrupt") {
                Ok(quarantine) => replace(path, &quarantine).err(),
                Err(se) => Some(se),
            };
            let msg = match quarantine_err {
                None => {
                    format!("quarantined corrupt DoH cache ({e}); starting with an empty cache")
                }
                Some(qe) => {
                    // Leave cache dirty so the next save attempts to overwrite the corrupt file.
                    cache.generation += 1;
                    format!(
                        "corrupt DoH cache ({e}) could not be quarantined ({qe}); starting with an empty cache"
                    )
                }
            };
            cache.notice = Some(io::Error::new(ErrorKind::InvalidData, msg));
        }
        Ok(cache)
    }

    pub fn has_disk(&self) -> bool {
        self.disk.is_some()
    }

    pub fn take_notice(&mut self) -> Option<io::Error> {
        self.notice.take()
    }

    fn decode(&mut self, text: &str, time: u64) -> io::Result<()> {
        let mut lines = text.lines();
        if lines.next() != Some(MAGIC) {
            return Err(invalid("unrecognized cache file"));
        }
        for (index, line) in lines.enumerate() {
            if index >= MAX_ENTRIES {
                return Err(invalid("excessive cache entries"));
            }
            let mut fields = line.split('\t');
            let name = fields
                .next()
                .and_then(|s| normalize_hostname(s).ok())
                .ok_or(invalid("invalid cached name"))?;
            let saved = fields
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(invalid("invalid cache timestamp"))?;
            let ttl = fields
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(invalid("invalid cached TTL"))?;
            let addresses = fields.next().ok_or(invalid("missing cached addresses"))?;
            if fields.next().is_some() || ttl == 0 || ttl > MAX_TTL {
                return Err(invalid("invalid cache entry"));
            }
            let mut ips = Vec::new();
            for s in addresses.split(',') {
                let ip: Ipv4Addr = s
                    .parse()
                    .map_err(|_| invalid("invalid cached IPv4 address"))?;
                if !public_address(ip) || ips.len() == MAX_IPS {
                    return Err(invalid("unusable cached address"));
                }
                ips.push(ip);
            }
            if time
                .checked_sub(saved)
                .is_none_or(|age| age >= u64::from(MAX_TTL))
            {
                continue;
            }
            let entry = Entry {
                saved,
                answer: Answer { ips, ttl },
            };
            if self.entries.insert(name, entry).is_some() {
                return Err(invalid("duplicate cache entry"));
            }
        }
        Ok(())
    }

    /// Fresh answers retain only their remaining TTL. A stale answer always has TTL zero.
    pub fn get(&self, name: &str, time: u64, allow_stale: bool) -> Option<Answer> {
        self.get_capped(name, time, allow_stale, MAX_TTL)
    }
    /// Like `get`, but an entry is fresh for at most `cap` seconds after it was saved.
    pub fn get_capped(&self, name: &str, time: u64, allow_stale: bool, cap: u32) -> Option<Answer> {
        let entry = self.entries.get(name)?;
        let age = time.checked_sub(entry.saved)?;
        let ttl = entry.answer.ttl.min(cap);
        if age >= u64::from(MAX_TTL) || (!allow_stale && age >= u64::from(ttl)) {
            return None;
        }
        Some(Answer {
            ips: entry.answer.ips.clone(),
            ttl: ttl.saturating_sub(age as u32),
        })
    }
    /// Removes a name in memory only. Persist with `flush` or `snapshot`.
    pub fn remove(&mut self, name: &str) {
        if self.entries.remove(name).is_some() {
            self.generation += 1;
        }
    }
    /// Stores an answer in memory only. Persist with `flush` or `snapshot`.
    pub fn insert(&mut self, name: &str, answer: &Answer, time: u64) {
        if answer.ttl == 0 || answer.ips.len() > MAX_IPS {
            self.remove(name);
            return;
        }
        if self.entries.len() >= MAX_ENTRIES
            && !self.entries.contains_key(name)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.saved)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            name.to_owned(),
            Entry {
                saved: time,
                answer: answer.clone(),
            },
        );
        self.generation += 1;
    }
    /// L-10: Also retries a pending write when `name` was already removed in memory, so a
    /// repeated NXDOMAIN cannot leave the old answer on disk after a failed save.
    pub fn forget(&mut self, name: &str) -> io::Result<()> {
        self.remove(name);
        self.flush()
    }
    pub fn put(&mut self, name: &str, answer: &Answer, time: u64) -> io::Result<()> {
        self.insert(name, answer, time);
        self.flush()
    }
    /// Writes the current state if it differs from the last successful save.
    pub fn flush(&mut self) -> io::Result<()> {
        let Some(snapshot) = self.snapshot() else {
            return Ok(());
        };
        snapshot.write()?;
        self.mark_saved(snapshot.generation);
        Ok(())
    }
    pub fn is_dirty(&self) -> bool {
        self.disk.is_some() && self.generation != self.saved
    }
    /// Serializes unsaved changes. Returns `None` without a disk file or pending changes.
    pub fn snapshot(&self) -> Option<Snapshot> {
        let (path, _) = self.disk.as_ref()?;
        if !self.is_dirty() {
            return None;
        }
        let mut text = format!("{MAGIC}\n");
        for (name, entry) in &self.entries {
            let ips: Vec<_> = entry.answer.ips.iter().map(ToString::to_string).collect();
            let (saved, ttl) = (entry.saved, entry.answer.ttl);
            let _ = writeln!(text, "{name}\t{saved}\t{ttl}\t{}", ips.join(","));
        }
        Some(Snapshot {
            path: path.clone(),
            text,
            generation: self.generation,
        })
    }
    /// Records a successful atomic rename of a snapshot.
    pub fn mark_saved(&mut self, generation: u64) {
        self.saved = self.saved.max(generation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn answer(ttl: u32) -> Answer {
        Answer {
            ips: vec![Ipv4Addr::new(1, 1, 1, 1)],
            ttl,
        }
    }

    #[test]
    fn ttl_and_hard_stale_deadline() {
        let mut c = Cache::default();
        c.put("example.org", &answer(10), 100).unwrap();
        assert_eq!(c.get("example.org", 109, false).unwrap().ttl, 1);
        assert!(c.get("example.org", 110, false).is_none());
        assert_eq!(c.get("example.org", 110, true).unwrap().ttl, 0);
        assert!(c.get("example.org", 99, true).is_none());
        assert!(c.get("example.org", 86500, true).is_none());
        c.put("example.org", &answer(0), 120).unwrap();
        assert!(c.get("example.org", 121, true).is_none());
    }
    #[test]
    fn corrupt_disk_addresses_are_rejected() {
        for row in [
            "bad.\t10\t15\t1.1.1.1",
            "a.org\t10\t30\t127.0.0.1",
            "a.org\t10\t86401\t1.1.1.1",
            "a.org\t10\t30\t1.1.1.1,195.175.254.2",
        ] {
            assert!(
                Cache::default()
                    .decode(&format!("{MAGIC}\n{row}"), 15)
                    .is_err()
            );
        }
    }
    #[test]
    fn cache_on_disk_round_trips_and_excludes_another_writer() {
        let dir = crate::test_dir("cache");
        let path = dir.join("lkg");
        let time = now().unwrap();
        {
            let mut c = Cache::open(Some(&path)).unwrap();
            assert_eq!(
                Cache::open(Some(&path)).err().unwrap().kind(),
                ErrorKind::WouldBlock
            );
            assert_eq!(
                super::super::Resolver::new(Some(&path))
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::WouldBlock
            );
            #[cfg(windows)]
            assert!(fs::remove_file(sibling(&path, ".lock").unwrap()).is_err());
            c.put("example.org", &answer(600), time).unwrap();
            c.put("example.net", &answer(45), time).unwrap();
        }
        let c = Cache::open(Some(&path)).unwrap();
        assert_eq!(c.get("example.org", time + 1, false).unwrap().ttl, 599);
        assert!(c.get("example.net", time + 46, false).is_none());
        drop(c);
        fs::remove_file(&path).unwrap();
        fs::remove_file(sibling(&path, ".lock").unwrap()).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn corrupt_cache_file_is_quarantined_without_blocking_startup() {
        let dir = crate::test_dir("cache");
        let path = dir.join("lkg");
        fs::write(&path, "not-a-valid-cache-header\nbad-row\n").unwrap();

        let mut c = Cache::open(Some(&path)).unwrap();
        assert!(c.get("example.org", now().unwrap(), true).is_none());
        let quarantined = sibling(&path, ".corrupt").unwrap();
        assert!(quarantined.exists());
        // L-14: The notice goes to the caller's log instead of a discarded stderr.
        let notice = c.take_notice().unwrap();
        assert!(
            notice
                .to_string()
                .starts_with("quarantined corrupt DoH cache")
        );
        assert!(c.take_notice().is_none());
        drop(c);

        let _ = fs::remove_file(&quarantined);
        let _ = fs::remove_file(sibling(&path, ".lock").unwrap());
        let _ = fs::remove_dir(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn locked_corrupt_cache_still_allows_startup_and_preserves_prior_quarantine() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = crate::test_dir("cache-locked-corrupt");
        let path = dir.join("lkg");
        let quarantined = sibling(&path, ".corrupt").unwrap();
        fs::write(&quarantined, b"previous-evidence").unwrap();
        fs::write(&path, "not-a-valid-cache-header\n").unwrap();
        // Hold the corrupt file open without delete sharing so quarantine rename fails with error 32.
        let scanner = OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&path)
            .unwrap();
        let mut c = Cache::open(Some(&path)).unwrap();
        assert!(c.get("example.org", now().unwrap(), true).is_none());
        let notice = c.take_notice().unwrap().to_string();
        assert!(notice.contains("could not be quarantined"), "{notice}");
        assert_eq!(fs::read(&quarantined).unwrap(), b"previous-evidence");
        assert!(c.is_dirty());
        drop(scanner);
        drop(c);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failed_save_stays_dirty_until_a_later_save_succeeds() {
        let dir = crate::test_dir("cache");
        let path = dir.join("lkg");
        let time = now().unwrap();
        let mut c = Cache::open(Some(&path)).unwrap();
        c.put("example.org", &answer(600), time).unwrap();
        assert!(!c.is_dirty());
        let old_file = fs::read(&path).unwrap();
        // A directory at the cache path makes the atomic rename fail.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(c.forget("example.org").is_err());
        assert!(c.is_dirty());
        // A repeated NXDOMAIN for a name already gone in memory still retries the write.
        assert!(c.forget("example.org").is_err());
        fs::remove_dir(&path).unwrap();
        fs::write(&path, old_file).unwrap();
        c.forget("example.org").unwrap();
        assert!(!c.is_dirty());
        assert!(c.snapshot().is_none());
        drop(c);
        let reopened = Cache::open(Some(&path)).unwrap();
        assert!(reopened.get("example.org", time, true).is_none());
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn in_memory_changes_wait_for_an_explicit_snapshot() {
        let dir = crate::test_dir("cache");
        let path = dir.join("lkg");
        let mut c = Cache::open(Some(&path)).unwrap();
        c.insert("example.org", &answer(600), 100);
        c.insert("example.net", &answer(60), 100);
        c.remove("example.net");
        assert!(!path.exists());
        let snapshot = c.snapshot().unwrap();
        assert_eq!(
            snapshot.text,
            format!("{MAGIC}\nexample.org\t100\t600\t1.1.1.1\n")
        );
        snapshot.write().unwrap();
        c.mark_saved(snapshot.generation);
        assert!(!c.is_dirty());
        assert_eq!(fs::read_to_string(&path).unwrap(), snapshot.text);
        // A memory-only cache never reports pending writes.
        let mut memory = Cache::default();
        memory.insert("example.org", &answer(600), 100);
        assert!(!memory.is_dirty() && memory.snapshot().is_none());
        drop(c);
        fs::remove_dir_all(&dir).unwrap();
    }
}
