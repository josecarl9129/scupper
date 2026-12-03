//! Inventory the durable journal plus this helper's spawn history.
//! Held names belong to this adapter. An unheld name with an existing interface
//! belongs to another owner: do not even inspect its path. Unheld names without
//! interfaces use the same guarded socket classification as held names.
//! Root-only writers can still replace a path between the final interface/vnode
//! observations and unlink: macOS has no unlink by fd/vnode. The consequence is
//! bounded to losing that socket and its wireguard-go exiting. Leave holds its
//! utun until cleanup finishes, preventing competing allocation of its name.
//! See `utun_journal` for storage safety and operator recovery instructions.
use super::NativePlatform;
use crate::platform::{Deadline, Enumeration, SysError, artifacts::Artifact};
use std::{
    collections::BTreeSet,
    os::{
        fd::AsFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
    time::Duration,
};

enum NameState {
    Absent,
    ForeignInterface,
    Stale(u64, u64),
}

impl NativePlatform {
    pub(super) fn record_artifact_name(&mut self, name: &str) -> Result<(), SysError> {
        self.artifact_journal
            .add(name)
            .map_err(|_| SysError::Failed("artifact names: journal write failed"))
    }
    fn holds_artifact_name(&self, name: &str) -> bool {
        self.utun
            .as_ref()
            .is_some_and(|held| held.handle.name() == name)
    }
    fn foreign_interface(&self, name: &str) -> bool {
        !self.holds_artifact_name(name) && scupper_darwin::interface_index(name).is_ok()
    }
    fn forget_artifact(&mut self, name: &str) {
        if self.holds_artifact_name(name) {
            return;
        }
        // A failed rewrite retains the in-memory name for the next fresh check.
        let _ = self.artifact_journal.remove(name);
    }
    /// Interrupt the helper-side spawn flow after readiness, before returning.
    #[cfg(feature = "qualification")]
    #[must_use]
    pub fn with_artifact_spawn_hook(
        mut self,
        hook: impl FnOnce() -> Result<(), SysError> + Send + 'static,
    ) -> Self {
        self.artifact_spawn_hook = Some(Box::new(hook));
        self
    }

    #[cfg_attr(not(feature = "qualification"), allow(clippy::unused_self))]
    pub(super) fn create_child_utun(&mut self) -> Result<scupper_darwin::UtunHandle, SysError> {
        #[cfg(feature = "qualification")]
        let utun = self
            .next_utun_unit
            .take()
            .map_or_else(scupper_darwin::utun_create, scupper_darwin::qual_utun_unit)
            .map_err(|_| SysError::Failed("native: utun create"))?;
        #[cfg(not(feature = "qualification"))]
        let utun =
            scupper_darwin::utun_create().map_err(|_| SysError::Failed("native: utun create"))?;
        #[cfg(feature = "qualification")]
        if let Some(hook) = &self.artifact_create_hook {
            hook(utun.name())?;
        }
        Ok(utun)
    }
    /// Request a released kernel unit for the name-reuse measurement.
    #[cfg(feature = "qualification")]
    pub fn qualification_next_utun_unit(&mut self, unit: u32) {
        self.next_utun_unit = Some(unit);
    }

    /// Inject an lstat read failure at the own-path metadata boundary.
    #[cfg(feature = "qualification")]
    #[must_use]
    pub fn with_artifact_metadata_error(mut self) -> Self {
        self.artifact_metadata_error = true;
        self
    }
    #[cfg_attr(not(feature = "qualification"), allow(clippy::unused_self))]
    fn artifact_metadata(&self, path: &Path) -> std::io::Result<std::fs::Metadata> {
        #[cfg(feature = "qualification")]
        if self.artifact_metadata_error {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        std::fs::symlink_metadata(path)
    }

    /// Write-ahead fixture registration, called before every child creation.
    #[cfg(feature = "qualification")]
    #[must_use]
    pub fn with_artifact_create_hook(
        mut self,
        hook: impl Fn(&str) -> Result<(), SysError> + Send + 'static,
    ) -> Self {
        self.artifact_create_hook = Some(Box::new(hook));
        self
    }

    /// Pause after stale classification, before the mandatory vnode recheck.
    #[cfg(feature = "qualification")]
    #[must_use]
    pub fn with_artifact_unlink_hook(
        mut self,
        hook: impl FnOnce(&str) -> Result<(), SysError> + Send + 'static,
    ) -> Self {
        self.artifact_unlink_hook = Some(Box::new(hook));
        self
    }
    fn artifact_names(&mut self, deadline: Deadline) -> Result<BTreeSet<String>, SysError> {
        self.expired(deadline)?;
        let mut names = self
            .artifact_journal
            .names()
            .map_err(|_| SysError::Failed("artifact names: journal unreadable"))?
            .clone();
        names.extend(self.records.history.iter().map(|c| c.utun.clone()));
        for name in &names {
            if !crate::utun_journal::valid_name(name) {
                return Err(SysError::Failed("artifact names: invalid recorded name"));
            }
        }
        Ok(names)
    }
    fn classify_artifact(&mut self, name: &str, deadline: Deadline) -> Result<NameState, SysError> {
        self.expired(deadline)?;
        if self.foreign_interface(name) {
            return Ok(NameState::ForeignInterface);
        }
        let path = Path::new("/var/run/wireguard").join(format!("{name}.sock"));
        self.trace_lazy(|| format!("artifact:{name}:metadata"));
        let socket = match self.artifact_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.expired(deadline)?;
                return Ok(NameState::Absent);
            }
            Err(_) => return Err(SysError::Failed("artifact: socket metadata error")),
        };
        if socket.file_type().is_symlink() {
            return Err(SysError::Failed("artifact: symlink"));
        }
        if socket.is_file() {
            return Err(SysError::Failed("artifact: regular file"));
        }
        if socket.is_dir() {
            return Err(SysError::Failed("artifact: directory"));
        }
        if !socket.file_type().is_socket() {
            return Err(SysError::Failed("artifact: not a socket"));
        }
        if socket.uid() != 0 {
            return Err(SysError::Failed("artifact: wrong owner"));
        }
        if socket.nlink() != 1 {
            return Err(SysError::Failed("artifact: extra links"));
        }
        let directory = std::fs::symlink_metadata("/var/run/wireguard")
            .map_err(|_| SysError::Failed("artifact: directory metadata error"))?;
        if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o022 != 0 {
            return Err(SysError::Failed("artifact: unsafe directory metadata"));
        }
        self.trace_lazy(|| format!("artifact:{name}:probe"));
        let connected = scupper_darwin::uapi_connect(&path, Duration::from_secs(deadline.0));
        self.expired(deadline)?;
        let state = match connected {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => Artifact::Stale,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(NameState::Absent);
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                return Err(SysError::TimedOut);
            }
            Err(_) => return Err(SysError::Failed("artifact: liveness probe error")),
            Ok(fd) => {
                // No UAPI request: connect, identify, then close at this scope.
                let peer = scupper_darwin::local_peerpid(fd.as_fd())
                    .map_err(|_| SysError::Failed("artifact: peer identity unreadable"))?;
                let owned = self
                    .records
                    .children
                    .iter()
                    .any(|child| u32::try_from(peer).ok() == Some(child.pid()));
                if owned {
                    // The unreaped spawn capability also covers a partial
                    // identity record. No PID can be reused before reaping it.
                    let current = scupper_darwin::sysctl_kern_proc_pid(
                        u32::try_from(peer)
                            .map_err(|_| SysError::Failed("artifact: peer identity unreadable"))?,
                    )
                    .map_err(|_| SysError::Failed("artifact: owned peer state unreadable"))?;
                    if current.is_some_and(|process| process.stat != 5) {
                        Artifact::OwnedLive
                    } else {
                        return Err(SysError::Failed("artifact: owned peer exited during probe"));
                    }
                } else {
                    Artifact::ForeignLive
                }
            }
        };
        self.expired(deadline)?;
        state.removable()?;
        Ok(NameState::Stale(socket.dev(), socket.ino()))
    }
    pub(super) fn artifact_inventory(&mut self, deadline: Deadline) -> Enumeration<Vec<String>> {
        self.trace_call("managed_artifacts");
        let result = (|| {
            let mut stale = vec![];
            let mut first = None;
            for name in self.artifact_names(deadline)? {
                match self.classify_artifact(&name, deadline) {
                    Ok(NameState::Stale(..)) => {
                        self.trace_lazy(|| format!("managed_artifacts:{name}:stale"));
                        stale.push(name);
                    }
                    Ok(classification) => {
                        let class = if matches!(classification, NameState::ForeignInterface) {
                            "foreign interface"
                        } else {
                            "absent"
                        };
                        self.trace_lazy(|| format!("managed_artifacts:{name}:{class}"));
                        self.forget_artifact(&name);
                    }
                    Err(error) => {
                        self.trace_lazy(|| format!("managed_artifacts:{name}:{error:?}"));
                        first.get_or_insert(error);
                    }
                }
            }
            if let Some(error) = first {
                return Err(error);
            }
            self.expired(deadline)?;
            Ok(stale)
        })();
        match result {
            Ok(stale) => Enumeration::Complete(stale),
            Err(error) => {
                self.trace_lazy(|| format!("managed_artifacts:{error:?}"));
                Enumeration::Incomplete(error)
            }
        }
    }
    fn cleanup_artifact_name(&mut self, name: &str, deadline: Deadline) -> Result<(), SysError> {
        let state = self.classify_artifact(name, deadline)?;
        let NameState::Stale(dev, ino) = state else {
            let class = if matches!(state, NameState::ForeignInterface) {
                "foreign interface"
            } else {
                "absent"
            };
            self.trace_lazy(|| format!("cleanup_artifacts:{name}:{class}"));
            self.forget_artifact(name);
            return Ok(());
        };
        #[cfg(feature = "qualification")]
        if let Some(hook) = self.artifact_unlink_hook.take() {
            hook(name)?;
        }
        self.expired(deadline)?;
        let path = Path::new("/var/run/wireguard").join(format!("{name}.sock"));
        // Last observations before unlink: interface presence, then dev/ino.
        // Only root can write this directory. macOS has no unlinkat by fd/vnode;
        // a root writer can still swap the path in the one-syscall window and
        // lose its socket (wireguard-go then exits). Holding the utun through
        // Leave cleanup excludes the competing interface/name allocation source.
        if self.foreign_interface(name) {
            self.trace_lazy(|| format!("cleanup_artifacts:{name}:foreign interface"));
            self.forget_artifact(name);
            return Ok(());
        }
        let current = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.forget_artifact(name);
                return Ok(());
            }
            Err(_) => return Err(SysError::Failed("artifact: recheck metadata error")),
        };
        if current.dev() != dev || current.ino() != ino || !current.file_type().is_socket() {
            return Err(SysError::Failed("artifact: path changed before unlink"));
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {
                self.trace_lazy(|| format!("cleanup_artifacts:{name}:removed stale socket"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(SysError::Failed("artifact: unlink error")),
        }
        self.forget_artifact(name);
        Ok(())
    }
    pub(super) fn artifact_cleanup(&mut self, deadline: Deadline) -> Result<(), SysError> {
        self.trace_call("cleanup_artifacts");
        let mut first = None;
        for name in self.artifact_names(deadline)? {
            if let Err(error) = self.cleanup_artifact_name(&name, deadline) {
                self.trace_lazy(|| format!("cleanup_artifacts:{name}:{error:?}"));
                first.get_or_insert(error);
            }
        }
        first.map_or_else(|| self.expired(deadline), Err)
    }
}

#[cfg(all(test, feature = "qualification"))]
mod tests {
    use super::*;
    #[test]
    fn journal_write_failure_has_its_own_reason() {
        let root =
            std::env::temp_dir().join(format!("missing-artifact-root-{}", std::process::id()));
        assert!(!root.exists());
        let mut p = NativePlatform::new(super::super::Paths::qualification(root)).unwrap();
        assert_eq!(
            p.record_artifact_name("utun7"),
            Err(SysError::Failed("artifact names: journal write failed"))
        );
    }
}
