use super::*;
use crate::win32::files::{self, Identity};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::PathBuf;

pub(super) const OLD: &str = "discordlane.previous.exe";
pub(super) const NEXT: &str = "discordlane.next.exe";
pub(super) const SAVED: &str = "task.previous.xml";
pub(super) const XML: &str = "task.xml";
pub(super) const EXE: &str = "discordlane.exe";
const STAGING_NAMES: &[&str] = &[OLD, NEXT, SAVED, XML];

fn is_staging_name(name: &str) -> bool {
    STAGING_NAMES.iter().any(|s| s.eq_ignore_ascii_case(name))
}

fn check_name(sub: &str, name: &str) -> bool {
    let sub_lower = sub.to_ascii_lowercase();
    let lower = name.to_ascii_lowercase();
    match sub_lower.as_str() {
        "logs" => matches!(lower.as_str(), "discordlane.log" | "discordlane.log.1"),
        "state" => {
            if matches!(
                lower.as_str(),
                "lkg.cache" | "lkg.cache.lock" | "lkg.cache.corrupt"
            ) {
                return true;
            }
            let Some((pid, n)) = lower
                .strip_prefix("lkg.cache.tmp-")
                .and_then(|s| s.split_once('-'))
            else {
                return false;
            };
            pid.parse::<u32>().is_ok()
                && n.parse::<u64>().is_ok()
                && lower.bytes().all(|b| b != b'+')
        }
        _ => false,
    }
}
fn other(path: &Path) -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        format!(
            "unexpected installation entry {}; review manually",
            path.display()
        ),
    )
}

pub(super) struct Directory {
    pub path: PathBuf,
    root: File,
    // Keep directory components pinned across all child operations.
    children: Vec<(PathBuf, File)>,
    pub exe_id: Option<Identity>,
    leftovers: Vec<(PathBuf, Identity)>,
}

impl Directory {
    pub fn open(root: &Path, create: bool) -> io::Result<Option<Self>> {
        let fresh = create && files::create_secure(root, false)?;
        let handle = match files::pin(root, true, false) {
            Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        files::trust_path(&handle, root, true, false)?;
        let mut dir = Self {
            path: root.to_owned(),
            root: handle,
            children: vec![],
            exe_id: None,
            leftovers: vec![],
        };
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if fresh {
                return Err(other(&path));
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(other(&path));
            };
            if name.eq_ignore_ascii_case(EXE) {
                let f = files::pin(&path, false, false)?;
                files::trust_path(&f, &path, false, false)?;
                dir.exe_id = Some(files::identity(&f, false)?);
            } else if name.eq_ignore_ascii_case("logs") || name.eq_ignore_ascii_case("state") {
                // Validated and pinned below.
            } else if is_staging_name(&name) {
                let f = files::pin(&path, false, false)?;
                files::trust_path(&f, &path, false, false)?;
                dir.leftovers.push((path, files::identity(&f, false)?));
            } else {
                return Err(other(&path));
            }
        }
        for sub in ["logs", "state"] {
            let path = root.join(sub);
            if create {
                files::create_secure(&path, true)?;
            }
            let f = match files::pin(&path, true, true) {
                Err(e) if !create && e.kind() == ErrorKind::NotFound => continue,
                other => other?,
            };
            files::trust_path(&f, &path, false, true)?;
            dir.children.push((path, f));
        }
        dir.inspect(false)?;
        Ok(Some(dir))
    }

    /// Only uninstall may discard recovery backups. During install, a lone saved
    /// binary with no current EXE is the only unambiguous interrupted switch.
    pub fn clean_leftovers(&mut self, allow_remove_backups: bool) -> io::Result<()> {
        if !allow_remove_backups {
            let backups: Vec<_> = self
                .leftovers
                .iter()
                .enumerate()
                .filter_map(|(i, (path, _))| {
                    let name = path.file_name()?.to_str()?;
                    (name.eq_ignore_ascii_case(OLD) || name.eq_ignore_ascii_case(SAVED))
                        .then_some((i, name))
                })
                .collect();
            match backups.as_slice() {
                [] => {}
                &[(index, name)] if self.exe_id.is_none() && name.eq_ignore_ascii_case(OLD) => {
                    let (path, id) = &self.leftovers[index];
                    // open() already verified the ACL. Recheck identity on the rename handle.
                    rename_retry(path, &self.path.join(EXE), *id)?;
                    self.exe_id = Some(*id);
                    self.leftovers.remove(index);
                }
                _ => {
                    let names = backups
                        .iter()
                        .map(|(_, name)| *name)
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(io::Error::other(format!(
                        "interrupted upgrade: preserved {names} in {}; inspect and reconcile the backups as Administrator or run discordlane uninstall before reinstalling",
                        self.path.display()
                    )));
                }
            }
        }
        let mut failures = Vec::new();
        let mut remaining = Vec::new();
        for (path, id) in self.leftovers.drain(..) {
            if let Err(e) = files::remove_pinned(&path, id, false)
                && e.kind() != ErrorKind::NotFound
            {
                failures.push(format!("{}: {e}", path.display()));
                remaining.push((path, id));
            }
        }
        self.leftovers = remaining;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "could not clean leftover staging files: {}",
                failures.join("; ")
            )))
        }
    }

    pub fn inspect(&self, remove: bool) -> io::Result<()> {
        files::same(&self.root, &self.path, true)?;
        for (path, handle) in &self.children {
            files::same(handle, path, true)?;
            let sub = path.file_name().unwrap().to_string_lossy();
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let file = entry.path();
                if !check_name(&sub, &entry.file_name().to_string_lossy()) {
                    return Err(other(&file));
                }
                // A live resolver can replace its snapshot between read_dir and open.
                let h = match files::pin(&file, false, true) {
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    res => res?,
                };
                files::trust_path(&h, &file, false, true)?;
                if remove {
                    let id = files::identity(&h, false)?;
                    drop(h);
                    files::remove_pinned(&file, id, false)?;
                }
            }
        }
        Ok(())
    }
    pub fn check_exe(&self) -> io::Result<()> {
        let path = self.path.join(EXE);
        match self.exe_id {
            Some(id) => {
                let f = files::pin(&path, false, false)?;
                files::trust_path(&f, &path, false, false)?;
                if files::identity(&f, false)? != id {
                    return Err(other(&path));
                }
            }
            None if path.try_exists()? => return Err(other(&path)),
            None => {}
        }
        Ok(())
    }
    pub fn remove(mut self) -> io::Result<()> {
        self.check_exe()?;
        self.clean_leftovers(true)?;
        self.inspect(true)?;
        if let Some(id) = self.exe_id {
            files::remove_pinned(&self.path.join(EXE), id, false)?;
        }
        for (path, handle) in self.children {
            let id = files::identity(&handle, true)?;
            drop(handle);
            files::remove_pinned(&path, id, true)?;
        }
        let id = files::identity(&self.root, true)?;
        drop(self.root);
        files::remove_pinned(&self.path, id, true)
    }
}

fn stage_handle(from: &mut File, path: &Path) -> io::Result<Identity> {
    from.seek(SeekFrom::Start(0))?;
    let expected_len = from.metadata()?.len();
    files::create_staged(path, |to| {
        let n = io::copy(from, to)?;
        if n == 0 || n != expected_len {
            return Err(io::Error::other("incomplete staged binary"));
        }
        files::trust_path(to, path, false, false)
    })
}
fn rename_retry(from: &Path, to: &Path, id: Identity) -> io::Result<()> {
    let limit = Instant::now() + COPY_RETRY_WINDOW;
    loop {
        match files::rename_pinned(from, to, id) {
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) && Instant::now() < limit => {
                thread::sleep(Duration::from_millis(200))
            }
            res => return files::with_path_hint(res, from),
        }
    }
}

/// The protected root admits no untrusted writers. Verified leftovers are cleaned under the lock.
pub(super) struct Upgrade<'a> {
    pub(super) root: &'a Path,
    exe_id: Option<Identity>,
    staged: Option<Identity>,
    saved: Option<Identity>,
    switched: bool,
    xml: Option<Identity>,
    old_xml: Option<Identity>,
}
impl<'a> Upgrade<'a> {
    pub fn new(root: &'a Path, exe_id: Option<Identity>) -> Self {
        Self {
            root,
            exe_id,
            staged: None,
            saved: None,
            switched: false,
            xml: None,
            old_xml: None,
        }
    }
    pub fn prepare(
        &mut self,
        src: &mut File,
        src_id: Identity,
        new_xml: &str,
        old_xml: Option<&str>,
    ) -> io::Result<()> {
        // Copy directly from the pinned source handle so pathname changes cannot swap the binary.
        if self.exe_id != Some(src_id) {
            self.staged = Some(stage_handle(src, &self.root.join(NEXT))?);
        }
        if let Some(old) = old_xml {
            self.old_xml = Some(task::save(&self.root.join(SAVED), old)?);
        }
        self.xml = Some(task::save(&self.root.join(XML), new_xml)?);
        Ok(())
    }
    pub fn switch(&mut self) -> io::Result<()> {
        let Some(staged) = self.staged else {
            return Ok(());
        };
        if let Some(id) = self.exe_id {
            rename_retry(&self.root.join(EXE), &self.root.join(OLD), id)?;
            self.saved = self.exe_id.take();
        }
        rename_retry(&self.root.join(NEXT), &self.root.join(EXE), staged)?;
        self.exe_id = self.staged.take();
        self.switched = true;
        Ok(())
    }
    pub fn revert(&mut self) -> io::Result<()> {
        if self.switched {
            let id = self
                .exe_id
                .ok_or_else(|| io::Error::other("missing switched binary identity"))?;
            rename_retry(&self.root.join(EXE), &self.root.join(NEXT), id)?;
            self.switched = false;
            self.staged = self.exe_id.take();
        }
        if let Some(id) = self.saved {
            rename_retry(&self.root.join(OLD), &self.root.join(EXE), id)?;
            self.exe_id = self.saved.take();
        }
        Ok(())
    }
    pub fn finish(&self) -> io::Result<()> {
        let mut errors = Vec::new();
        for (owned, name) in [
            (self.saved, OLD),
            (self.old_xml, SAVED),
            (self.staged, NEXT),
            (self.xml, XML),
        ] {
            if let Some(id) = owned
                && let Err(e) = files::remove_pinned(&self.root.join(name), id, false)
                && e.kind() != ErrorKind::NotFound
            {
                errors.push(format!("{name}: {e}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn file_id(path: &Path) -> Identity {
        files::identity(&files::pin(path, false, false).unwrap(), false).unwrap()
    }

    // Exercise recovery with real file identities under a standard token. The
    // separate protected-root test exercises the ACL checks in Directory::open.
    fn interrupted(names: &[&str]) -> Directory {
        let path = crate::test_dir("interrupted");
        let mut dir = Directory {
            root: files::pin(&path, true, false).unwrap(),
            path,
            children: vec![],
            exe_id: None,
            leftovers: vec![],
        };
        for &name in names {
            let file = dir.path.join(name);
            fs::write(&file, name).unwrap();
            let id = file_id(&file);
            if name == EXE {
                dir.exe_id = Some(id);
            } else {
                dir.leftovers.push((file, id));
            }
        }
        dir
    }

    #[test]
    fn install_cleans_pre_switch_temps_and_recovers_a_lone_saved_binary() {
        for binary in [None, Some(EXE), Some(OLD)] {
            let mut names = vec![NEXT, XML];
            names.extend(binary);
            let mut dir = interrupted(&names);
            let root = dir.path.clone();
            let id = binary.map(|name| file_id(&root.join(name)));
            dir.clean_leftovers(false).unwrap();
            assert!(dir.leftovers.is_empty());
            assert_eq!(dir.exe_id, id);
            assert_eq!(
                fs::read_dir(&root).unwrap().count(),
                usize::from(binary.is_some())
            );
            if let Some(name) = binary {
                assert_eq!(file_id(&root.join(EXE)), id.unwrap());
                assert_eq!(fs::read_to_string(root.join(EXE)).unwrap(), name);
            }
            drop(dir);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn install_preserves_ambiguous_recovery_files_and_lists_them() {
        for names in [
            &[EXE, OLD][..],
            &[EXE, SAVED],
            &[EXE, OLD, SAVED, XML],
            &[OLD, SAVED],
            &[SAVED],
            &[EXE, "DISCORDLANE.PREVIOUS.EXE", "TASK.PREVIOUS.XML"],
        ] {
            let mut dir = interrupted(names);
            let root = dir.path.clone();
            let msg = dir.clean_leftovers(false).unwrap_err().to_string();
            assert!(
                msg.contains("discordlane uninstall") && msg.contains(&root.display().to_string())
            );
            for &name in names {
                if name != EXE && name != XML {
                    assert!(msg.contains(name), "{msg}");
                }
                assert_eq!(fs::read_to_string(root.join(name)).unwrap(), name);
            }
            drop(dir);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn uninstall_removes_verified_backups_without_restoring_them() {
        let dir = interrupted(&[NEXT, XML, OLD, SAVED]);
        let path = dir.path.clone();
        dir.remove().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn prepare_never_claims_an_existing_staging_name() {
        for name in [NEXT, SAVED, XML] {
            let root = crate::test_dir("stage-collision");
            fs::write(root.join(EXE), b"source").unwrap();
            fs::write(root.join(name), b"keep").unwrap();
            let mut source = files::pin(&root.join(EXE), false, false).unwrap();
            let id = files::identity(&source, false).unwrap();
            // For XML collisions, use the installed executable as the source so no copy is needed.
            let mut change = Upgrade::new(&root, (name != NEXT).then_some(id));
            let e = change
                .prepare(&mut source, id, "<new/>", Some("<old/>"))
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::AlreadyExists);
            change.finish().unwrap();
            assert_eq!(fs::read(root.join(name)).unwrap(), b"keep");
            assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
            drop(source);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn strict_flat_inventory_includes_only_known_cache_temps() {
        for name in [
            "lkg.cache",
            "lkg.cache.tmp-12-45",
            "lkg.cache.corrupt",
            "lkg.cache.lock",
        ] {
            assert!(check_name("state", name));
        }
        for name in [
            "user.txt",
            "lkg.cache.tmp-1-2.exe",
            "lkg.cache.tmp-+1-2",
            "nested",
            "discordlane.log",
        ] {
            assert!(!check_name("state", name));
        }
        assert!(check_name("logs", "discordlane.log.1"));
        assert!(check_name("LOGS", "DISCORDLANE.LOG.1"));
        assert!(check_name("State", "LKG.CACHE.TMP-12-45"));
        assert!(!check_name("logs", "notes.txt"));
        assert!(is_staging_name("DISCORDLANE.NEXT.EXE"));
        assert!(is_staging_name("task.previous.xml"));
        assert!(!is_staging_name("user.txt"));
    }

    #[test]
    fn finish_cleans_other_staging_files_even_if_one_cannot_be_removed() {
        let root = crate::test_dir("finish-all");
        let mut u = Upgrade::new(&root, None);
        fs::write(root.join(OLD), b"old").unwrap();
        u.saved = Some(file_id(&root.join(OLD)));
        fs::rename(root.join(OLD), root.join("moved")).unwrap();
        fs::write(root.join(OLD), b"keep").unwrap();
        u.old_xml = Some(task::save(&root.join(SAVED), "old").unwrap());
        u.xml = Some(task::save(&root.join(XML), "new").unwrap());
        fs::write(root.join(NEXT), b"new").unwrap();
        u.staged = Some(file_id(&root.join(NEXT)));
        let err = u.finish().unwrap_err();
        assert!(err.to_string().contains(OLD));
        assert_eq!(fs::read(root.join(OLD)).unwrap(), b"keep");
        assert!(!root.join(NEXT).exists());
        assert!(!root.join(SAVED).exists());
        assert!(!root.join(XML).exists());
        u.saved = None;
        u.finish().unwrap(); // Already-removed artifacts are harmless.
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn rollback_restores_previous_binary_even_on_partial_switch() {
        for missing in [false, true] {
            let root = crate::test_dir("upgrade");
            fs::write(root.join(EXE), b"v1").unwrap();
            fs::write(root.join(NEXT), b"v2").unwrap();
            let old = file_id(&root.join(EXE));
            let next = file_id(&root.join(NEXT));
            let mut u = Upgrade::new(&root, Some(old));
            u.staged = Some(next);
            if missing {
                fs::remove_file(root.join(NEXT)).unwrap();
            }
            assert_eq!(u.switch().is_err(), missing);
            assert_eq!(u.saved, Some(old));
            assert_eq!(u.exe_id, (!missing).then_some(next));
            assert_eq!(fs::read(root.join(OLD)).unwrap(), b"v1");
            u.revert().unwrap();
            assert_eq!(u.exe_id, Some(old));
            assert_eq!(u.staged, Some(next));
            u.finish().unwrap();
            assert_eq!(fs::read(root.join(EXE)).unwrap(), b"v1");
            assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn protected_install_and_safe_removal_in_temp_only() {
        let temp = crate::test_dir("secure-install");
        let root = temp.join("install");
        // Setting the Administrators owner requires a token that can assign that SID.
        if !crate::win32::is_elevated() {
            eprintln!("Standard token: testing owner rejection without requesting elevation.");
            assert!(Directory::open(&temp, false).is_err());
            fs::remove_dir(temp).unwrap();
            return;
        }
        eprintln!("Elevated token: testing bootstrap and removal inside temporary directory.");
        let dir = Directory::open(&root, true).unwrap().unwrap();
        let src = temp.join("src");
        fs::write(&src, b"fixture").unwrap();
        let mut src_file = files::pin(&src, false, false).unwrap();
        let src_id = files::identity(&src_file, false).unwrap();
        let mut u = Upgrade::new(&root, dir.exe_id);
        u.prepare(&mut src_file, src_id, "<Task/>", None).unwrap();
        drop(src_file);
        u.switch().unwrap();
        u.finish().unwrap();
        drop(dir);
        let data = root.join("state");
        let cache = data.join("lkg.cache");
        fs::write(&cache, b"fixture").unwrap();
        // Verified leftover staging files must not block subsequent open/remove.
        fs::write(root.join(NEXT), b"leftover").unwrap();
        fs::write(root.join(XML), b"<Task/>").unwrap();
        let mut recovered = Directory::open(&root, false).unwrap().unwrap();
        recovered.clean_leftovers(false).unwrap();
        assert!(!root.join(NEXT).exists());
        assert!(!root.join(XML).exists());
        drop(recovered);
        let other = root.join("logs").join("user.txt");
        fs::write(&other, b"keep").unwrap();
        assert!(Directory::open(&root, false).is_err());
        assert_eq!(fs::read(&other).unwrap(), b"keep");
        fs::remove_file(other).unwrap();
        fs::write(root.join(OLD), b"saved binary").unwrap();
        fs::write(root.join(SAVED), b"saved task").unwrap();
        let dir = Directory::open(&root, false).unwrap().unwrap();
        dir.remove().unwrap();
        assert!(!root.exists());
        fs::remove_dir_all(temp).unwrap();
    }

    struct Fixture {
        current: Option<task::Task>,
        fail: &'static str,
        root: PathBuf,
        next: task::Task,
        old: task::Task,
    }
    impl Fixture {
        fn new(fail: &'static str) -> Self {
            let old = task::Task {
                args: "old".into(),
                xml: "<Task>old</Task>".into(),
                running: true,
            };
            let next = task::Task {
                args: "new".into(),
                xml: "<Task>new</Task>".into(),
                running: false,
            };
            Self {
                current: Some(old.clone()),
                fail,
                root: crate::test_dir("transaction"),
                next,
                old,
            }
        }
        fn check(&self, op: &str) -> io::Result<()> {
            if self.fail == op {
                return Err(io::Error::other(format!("simulated {op} failure")));
            }
            Ok(())
        }
    }
    impl Tasks for Fixture {
        fn query(&self) -> io::Result<Option<task::Task>> {
            Ok(self.current.clone())
        }
        fn register(&mut self, path: &Path, expected_existing: Option<&str>) -> io::Result<()> {
            let restore = path.ends_with(SAVED);
            assert_eq!(
                expected_existing,
                self.current.as_ref().map(|t| t.args.as_str())
            );
            if !restore {
                if self.fail == "intervening" {
                    self.current = Some(self.next.clone());
                    return Err(ErrorKind::AlreadyExists.into());
                }
                self.check("register")?;
            }
            let t = if restore { &self.old } else { &self.next };
            assert_eq!(fs::read(path)?, encode_utf16le_bom(&t.xml));
            assert_eq!(fs::read(self.root.join(EXE))?, t.args.as_bytes());
            self.current = Some(task::Task {
                running: false,
                ..t.clone()
            });
            Ok(())
        }
        fn stop(&mut self, args: &str) -> io::Result<()> {
            self.check("stop")?;
            let t = self.current.as_mut().unwrap();
            assert_eq!(t.args, args);
            t.running = false;
            Ok(())
        }
        fn run(&mut self) -> io::Result<()> {
            if self.current.as_ref().unwrap().args == "new" {
                self.check("run")?
            }
            self.current.as_mut().unwrap().running = true;
            Ok(())
        }
        fn delete(&mut self, _: &str) -> io::Result<()> {
            self.check("delete")?;
            if self.fail != "lingering" {
                self.current = None;
            }
            Ok(())
        }
        fn verify_restore(&self, args: &str) -> io::Result<bool> {
            assert_eq!(args, self.old.args);
            assert_eq!(self.current.as_ref(), Some(&self.old));
            Ok(self.fail != "degraded")
        }
    }

    fn staged_change<'a>(
        root: &'a Path,
        old: Option<&task::Task>,
        next: &task::Task,
    ) -> Upgrade<'a> {
        let exe = old.map(|t| {
            fs::write(root.join(EXE), &t.args).unwrap();
            file_id(&root.join(EXE))
        });
        let mut change = Upgrade::new(root, exe);
        fs::write(root.join(NEXT), &next.args).unwrap();
        change.staged = Some(file_id(&root.join(NEXT)));
        change.old_xml = old.map(|t| task::save(&root.join(SAVED), &t.xml).unwrap());
        change.xml = Some(task::save(&root.join(XML), &next.xml).unwrap());
        change
    }

    #[test]
    fn failed_create_does_not_stop_or_delete_an_intervening_task() {
        let mut sim = Fixture::new("intervening");
        sim.current = None;
        let root = sim.root.clone();
        let mut change = staged_change(&root, None, &sim.next);
        let e = apply_upgrade(
            &mut sim,
            None,
            "new",
            &mut change,
            || Ok(()),
            || panic!(),
            || panic!(),
        )
        .unwrap_err();
        assert!(e.to_string().contains("task changed unexpectedly"));
        assert_eq!(sim.current, Some(sim.next));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failure_restores_saved_xml_exe_and_running_state() {
        for fail in ["recheck", "register", "run", "activate"] {
            let mut sim = Fixture::new(fail);
            let root = sim.root.clone();
            let old = sim.old.clone();
            let mut change = staged_change(&root, Some(&old), &sim.next);
            let res = apply_upgrade(
                &mut sim,
                Some(&old),
                "new",
                &mut change,
                || {
                    if fail == "recheck" {
                        Err(io::Error::other("vanished file"))
                    } else {
                        Ok(())
                    }
                },
                || Err(io::Error::other("listener timeout")),
                || panic!("no IPv6 to reconcile"),
            );
            assert!(res.unwrap_err().to_string().contains("rolled back"));
            assert_eq!(sim.current.unwrap(), old);
            assert_eq!(fs::read(root.join(EXE)).unwrap(), b"old");
            assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn degraded_rollback_reconciles_existing_hosts_state_without_reactivating_off_or_expanding() {
        for (fail, initial_hosts) in [
            (false, b"127.0.0.1 localhost\r\n".to_vec()),
            (
                false,
                crate::hosts::apply_block_bytes(
                    b"127.0.0.1 localhost\r\n",
                    DomainPolicy::default(),
                    true,
                )
                .unwrap(),
            ),
            (true, b"127.0.0.1 localhost\r\n".to_vec()),
        ] {
            let mut sim = Fixture::new("degraded");
            sim.old.args.push_str(" --bind-v6 [::1]:443 --include-beta");
            sim.current = Some(sim.old.clone());
            let old = sim.old.clone();
            let root = sim.root.clone();
            let mut change = staged_change(&root, Some(&old), &sim.next);
            let mut hosts_bytes = initial_hosts.clone();
            let mut reconciled = false;
            let error = apply_upgrade(
                &mut sim,
                Some(&old),
                "new",
                &mut change,
                || Ok(()),
                || {
                    Err(io::Error::new(
                        ErrorKind::TimedOut,
                        ListenerTimeout(vec!["127.77.0.1:80".parse().unwrap()]),
                    ))
                },
                || {
                    reconciled = true;
                    if fail {
                        return Err(io::Error::other("locked hosts"));
                    }
                    if let Some(after) =
                        crate::hosts::degrade_block_to_ipv4_only_bytes(&hosts_bytes)?
                    {
                        hosts_bytes = after;
                    }
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(reconciled);
            if !fail {
                let text = std::str::from_utf8(&hosts_bytes).unwrap();
                assert!(!text.contains("::1"), "{text}");
                // Must NEVER add beta domains even though the saved task had --include-beta.
                assert!(!text.contains("ptb.discord.com"), "{text}");
                // When hosts was off (no DiscordLane block), rollback must keep it completely absent.
                if initial_hosts == b"127.0.0.1 localhost\r\n" {
                    assert_eq!(hosts_bytes, initial_hosts);
                } else {
                    assert!(text.contains("127.77.0.1 discord.com"), "{text}");
                }
            }
            assert_eq!(is_http_port_conflict(&error), !fail);
            assert_eq!(error.to_string().contains("rollback incomplete"), fail);
            assert_eq!(error.to_string().contains("locked hosts"), fail);
            assert_eq!(root.join(SAVED).exists(), fail);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn only_http_timeouts_with_clean_rollback_are_retryable() {
        for (missing, retry) in [
            (&["127.77.0.1:80"][..], true),
            (&["[::1]:80"], true),
            (&["127.77.0.1:80", "[::1]:80"], true),
            (&["127.77.0.1:443"], false),
            (&["[::1]:443", "127.77.0.1:80"], false),
            (&[], false),
        ] {
            let mut sim = Fixture::new("");
            let old = sim.old.clone();
            let root = sim.root.clone();
            let mut change = staged_change(&root, Some(&old), &sim.next);
            let e = apply_upgrade(
                &mut sim,
                Some(&old),
                "new",
                &mut change,
                || Ok(()),
                || {
                    if missing.is_empty() {
                        return Err(io::Error::new(ErrorKind::TimedOut, "port 80 probe failed"));
                    }
                    Err(io::Error::new(
                        ErrorKind::TimedOut,
                        ListenerTimeout(missing.iter().map(|s| s.parse().unwrap()).collect()),
                    ))
                },
                || panic!(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("rolled back"));
            assert_eq!(is_http_port_conflict(&e), retry, "{e}");
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn post_commit_cleanup_failure_is_not_retryable() {
        let mut sim = Fixture::new("");
        let root = sim.root.clone();
        let old = sim.old.clone();
        let mut change = staged_change(&root, Some(&old), &sim.next);
        let e = apply_upgrade(
            &mut sim,
            Some(&old),
            "new",
            &mut change,
            || Ok(()),
            || {
                fs::rename(root.join(XML), root.join("original"))?;
                fs::write(root.join(XML), "keep")?;
                Ok(false)
            },
            || panic!(),
        )
        .unwrap_err();
        assert!(e.to_string().contains("installed, but"));
        assert!(!is_http_port_conflict(&e));
        assert_eq!(fs::read_to_string(root.join(XML)).unwrap(), "keep");
        assert_eq!(fs::read_to_string(root.join(EXE)).unwrap(), "new");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn uninstall_keeps_files_on_failure_and_propagates_partial_cleanup() {
        for fail in ["hosts", "stop", "delete", "lingering", "files"] {
            let mut sim = Fixture::new(fail);
            let old = sim.old.clone();
            let mut removed = false;
            let res = remove_verified(
                &mut sim,
                Some(&old),
                || {
                    if fail == "hosts" {
                        Err(io::Error::other("locked"))
                    } else {
                        Ok(())
                    }
                },
                || {
                    removed = true;
                    Err(io::Error::other("file still in use"))
                },
            );
            assert!(res.is_err());
            assert_eq!(removed, fail == "files");
            if fail == "hosts" {
                assert_eq!(sim.current.unwrap(), old)
            }
            fs::remove_dir(sim.root).unwrap();
        }
    }
}
