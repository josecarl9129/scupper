//! Adapter-owned name journal at `Paths.root/utun-names`.
//!
//! Version 1 is `scupper-utun-names 1\n`, then one validated `utun<digits>`
//! per line. Missing means empty: no earlier helper version created native child
//! sockets. Deleting this journal can leave only stale sockets, which refuse
//! connections and which wireguard-go removes when it next starts at that name.
//! Invalid or inaccessible storage is never an empty inventory. Writes use a
//! private temporary file, file `F_FULLFSYNC` on macOS, rename, then directory fsync.
//! This journal is single-writer. First access sweeps abandoned root-owned
//! regular `.utun-names-*` temporaries in the protected root directory.
//!
//! Operator recovery: every blocked name is traced with its class. An owned
//! child still listening means `StopChild` has not completed: stop/reap that child
//! before retrying. A foreign live listener without an interface must be identified
//! with `sudo lsof -U /var/run/wireguard/utunN.sock` and stopped before retrying.
//! An unheld name with an interface belongs to its current owner and is pruned
//! without probing its path. Symlink, file, directory, wrong owner, extra links,
//! unsafe directory, probe/identity/metadata errors or a changed vnode require
//! inspection of the named path and directory; correct the condition and retry.
//! Never delete a listener's path to stop it. Timeouts require a fresh retry and
//! inspection if persistent. Journal unreadable means inspect its format, owner
//! and mode; after inspection, delete a corrupt journal. ENOENT is the empty set:
//! deleting it loses stale-socket discovery for released names, but future
//! wireguard-go startup removes its stale path. Journal write failed requires
//! fixing storage space, permissions or I/O before retrying.
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_BYTES: u64 = 64 * 1024;
const HEADER: &str = "scupper-utun-names 1\n";
static NEXT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn valid_name(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(crate) struct Journal {
    path: PathBuf,
    names: Option<BTreeSet<String>>,
    owner: fn(u32) -> bool,
}
impl Journal {
    #[cfg(any(feature = "qualification", test))]
    pub(crate) fn new(root: &Path) -> Self {
        Self {
            path: root.join("utun-names"),
            names: None,
            owner: |uid| uid == 0,
        }
    }
    pub(crate) fn names(&mut self) -> io::Result<&BTreeSet<String>> {
        if self.names.is_none() {
            let root = self.path.parent().ok_or_else(invalid)?;
            let metadata = fs::symlink_metadata(root)?;
            if !metadata.is_dir() || !((self.owner)(metadata.uid())) || metadata.mode() & 0o022 != 0
            {
                return Err(invalid());
            }
            sweep_temporaries(root, self.owner)?;
            self.names = Some(read(&self.path, self.owner)?);
        }
        self.names.as_ref().ok_or_else(invalid)
    }
    pub(crate) fn add(&mut self, name: &str) -> io::Result<()> {
        if !valid_name(name) {
            return Err(invalid());
        }
        let mut names = self.names()?.clone();
        names.insert(name.to_owned());
        // Even an existing name is synced again: a prior directory fsync may
        // have failed after rename. No child may start on that uncertainty.
        self.replace(names)
    }
    pub(crate) fn remove(&mut self, name: &str) -> io::Result<()> {
        let mut names = self.names()?.clone();
        if !names.remove(name) {
            return Ok(());
        }
        self.replace(names)
    }
    fn replace(&mut self, names: BTreeSet<String>) -> io::Result<()> {
        rewrite(&self.path, &names, self.owner, || Ok(()))?;
        self.names = Some(names);
        Ok(())
    }
}

fn open_journal(path: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    Ok(File::from(fd))
}
fn sweep_temporaries(root: &Path, owner: impl Fn(u32) -> bool) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".utun-names-")
        {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.is_file() && owner(metadata.uid()) {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn read(path: &Path, owner: impl Fn(u32) -> bool) -> io::Result<BTreeSet<String>> {
    let before = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(error),
    };
    if !before.is_file() || before.mode() & 0o7777 != 0o600 || !owner(before.uid()) {
        return Err(invalid());
    }
    let file = open_journal(path)?;
    let after = file.metadata()?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.is_file()
        || after.mode() & 0o7777 != 0o600
        || !owner(after.uid())
        || after.len() > MAX_BYTES
    {
        return Err(invalid());
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    let body = text.strip_prefix(HEADER).ok_or_else(invalid)?;
    if !body.is_empty() && !body.ends_with('\n') {
        return Err(invalid());
    }
    let mut names = BTreeSet::new();
    for name in body.split_terminator('\n') {
        if !valid_name(name) || !names.insert(name.to_owned()) {
            return Err(invalid());
        }
    }
    Ok(names)
}
fn rewrite(
    path: &Path,
    names: &BTreeSet<String>,
    owner: impl Fn(u32) -> bool,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let root = path.parent().ok_or_else(invalid)?;
    let temporary = root.join(format!(
        ".utun-names-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        if !owner(file.metadata()?.uid()) {
            return Err(invalid());
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(HEADER.as_bytes())?;
        for name in names {
            if !valid_name(name) {
                return Err(invalid());
            }
            writeln!(file, "{name}")?;
        }
        if file.metadata()?.len() > MAX_BYTES {
            return Err(invalid());
        }
        #[cfg(target_os = "macos")]
        scupper_darwin::full_sync(&file)?;
        #[cfg(not(target_os = "macos"))]
        file.sync_all()?;
        before_rename()?;
        fs::rename(&temporary, path)?;
        File::open(root)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileTypeExt;
    fn rewrite(
        path: &Path,
        names: &BTreeSet<String>,
        hook: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        super::rewrite(path, names, |_| true, hook)
    }
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "utun-journal-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> PathBuf {
            self.0.join("utun-names")
        }
        fn write(&self, text: &str) {
            fs::write(self.path(), text).unwrap();
            fs::set_permissions(self.path(), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn missing_is_empty_but_unreadable_is_not() {
        let f = Fixture::new();
        assert!(read(&f.path(), |_| true).unwrap().is_empty());
        fs::create_dir(f.path()).unwrap();
        assert!(read(&f.path(), |_| true).is_err());
        fs::remove_dir(f.path()).unwrap();
        std::os::unix::fs::symlink(f.0.join("missing"), f.path()).unwrap();
        assert!(read(&f.path(), |_| true).is_err());
    }
    #[test]
    fn invalid_versions_lines_duplicates_modes_and_owners() {
        let f = Fixture::new();
        for text in [
            "",
            "scupper-utun-names 2\n",
            "scupper-utun-names 1\nutun\n",
            "scupper-utun-names 1\nutun1\nutun1\n",
            "scupper-utun-names 1\nutun1",
            "scupper-utun-names 1\n../utun1\n",
            "scupper-utun-names 1\nutun1\n\n",
            "scupper-utun-names 1\nutun1\r\n",
        ] {
            f.write(text);
            assert!(read(&f.path(), |_| true).is_err(), "{text:?}");
        }
        f.write("scupper-utun-names 1\nutun123\n");
        assert!(read(&f.path(), |_| true).is_ok());
        assert!(read(&f.path(), |_| false).is_err());
        fs::set_permissions(f.path(), fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read(&f.path(), |_| true).is_err());
    }
    #[test]
    fn add_reload_remove_and_owner_refusal() {
        let f = Fixture::new();
        let mut journal = Journal::new(&f.0);
        journal.owner = |_| true;
        assert!(journal.names().unwrap().is_empty());
        journal.add("utun8").unwrap();
        journal.add("utun8").unwrap();
        journal.add("utun12").unwrap();
        drop(journal);
        let mut journal = Journal::new(&f.0);
        journal.owner = |_| true;
        assert_eq!(
            journal.names().unwrap(),
            &BTreeSet::from(["utun8".into(), "utun12".into()])
        );
        journal.owner = |_| false;
        assert!(journal.remove("utun8").is_err());
        assert!(journal.names().unwrap().contains("utun8"));
        assert!(read(&f.path(), |_| true).unwrap().contains("utun8"));
        journal.owner = |_| true;
        journal.remove("utun8").unwrap();
        journal.remove("utun12").unwrap();
        assert!(read(&f.path(), |_| true).unwrap().is_empty());
        assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
    }
    #[test]
    fn nofollow_nonblocking_open_and_size_cap() {
        let f = Fixture::new();
        let link = f.0.join("link");
        f.write("scupper-utun-names 1\nutun1\n");
        std::os::unix::fs::symlink(f.path(), &link).unwrap();
        assert!(open_journal(&link).is_err());
        let fifo = f.0.join("fifo");
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let file = open_journal(&fifo).unwrap();
        assert!(file.metadata().unwrap().file_type().is_fifo());
        f.write(&"x".repeat(usize::try_from(MAX_BYTES + 1).unwrap()));
        assert!(read(&f.path(), |_| true).is_err());
    }
    #[test]
    fn abandoned_temporaries_are_swept_once_without_following_links() {
        let f = Fixture::new();
        let stale = f.0.join(".utun-names-1-0");
        let link = f.0.join(".utun-names-link");
        let directory = f.0.join(".utun-names-directory");
        fs::write(&stale, b"abandoned").unwrap();
        std::os::unix::fs::symlink(&stale, &link).unwrap();
        fs::create_dir(&directory).unwrap();
        let mut j = Journal::new(&f.0);
        j.owner = |_| true;
        j.names().unwrap();
        assert!(!stale.exists());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(directory.is_dir());
        fs::write(&stale, b"created after first read").unwrap();
        j.names().unwrap();
        assert!(stale.exists());
    }
    #[test]
    fn atomic_rewrite_and_failure_preserve_the_old_name() {
        let f = Fixture::new();
        let old = BTreeSet::from(["utun1".to_owned()]);
        rewrite(&f.path(), &old, || Ok(())).unwrap();
        let held = File::open(f.path()).unwrap();
        let next = BTreeSet::from(["utun2".to_owned()]);
        assert!(
            rewrite(&f.path(), &next, || {
                assert_eq!(read(&f.path(), |_| true)?, old);
                Err(io::ErrorKind::WriteZero.into())
            })
            .is_err()
        );
        assert_eq!(read(&f.path(), |_| true).unwrap(), old);
        let mut j = Journal::new(&f.0);
        j.names = Some(old.clone());
        j.owner = |_| true;
        assert!(j.add("bad").is_err());
        j.add("utun1").unwrap();
        let saved = j.path.clone();
        j.path = f.0.join("missing-parent/utun-names");
        assert!(j.remove("utun1").is_err());
        assert_eq!(j.names().unwrap(), &old);
        j.path = saved;
        rewrite(&f.path(), &next, || Ok(())).unwrap();
        assert_ne!(
            held.metadata().unwrap().ino(),
            fs::metadata(f.path()).unwrap().ino()
        );
        assert_eq!(read(&f.path(), |_| true).unwrap(), next);
        assert_eq!(fs::metadata(f.path()).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
    }
}
