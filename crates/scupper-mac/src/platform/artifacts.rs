//! Own-path socket states shared by the adapter and its model.
use super::{Deadline, Enumeration, Platform, SysError};
/// Classification of one recorded name. Unrelated directory entries are absent
/// from this model because they never participate in an inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Artifact {
    /// No directory entry.
    Absent,
    /// An unheld name belongs to an existing interface; its path is not inspected.
    ForeignInterface,
    /// A protected socket whose connect refused, with no foreign interface.
    Stale,
    /// An owned child still accepts connections.
    OwnedLive,
    /// Another process accepts connections.
    ForeignLive,
    /// A non-socket entry.
    Other,
    /// Observation could not establish a safe classification.
    Unknown(SysError),
}
impl Artifact {
    /// Live and unknown paths cannot be removed.
    ///
    /// # Errors
    /// Returns the reason a live or unknown path must be retained.
    pub fn removable(&self) -> Result<bool, SysError> {
        match self {
            Self::Absent | Self::ForeignInterface => Ok(false),
            Self::Stale => Ok(true),
            Self::OwnedLive => Err(SysError::Failed("owned child still listening")),
            Self::ForeignLive => Err(SysError::Failed(
                "foreign process listening at recorded name",
            )),
            Self::Other => Err(SysError::Failed("artifact: not a socket")),
            Self::Unknown(error) => Err(error.clone()),
        }
    }
}

/// Shared assertions used with both the model and real own-path fixtures.
///
/// # Errors
/// Returns unexpected adapter errors.
pub fn contract(
    p: &mut impl Platform,
    deadline: Deadline,
    expected: &Artifact,
) -> Result<(), SysError> {
    if let Ok(stale) = expected.removable() {
        let Enumeration::Complete(entries) = p.managed_artifacts(deadline) else {
            return Err(SysError::Failed("artifact contract: incomplete inventory"));
        };
        if entries.is_empty() == stale {
            return Err(SysError::Failed(
                "artifact contract: stale inventory mismatch",
            ));
        }
        p.cleanup_artifacts(deadline)?;
        if p.managed_artifacts(deadline) != Enumeration::Complete(vec![]) {
            return Err(SysError::Failed("artifact contract: absence not confirmed"));
        }
    } else if !matches!(p.managed_artifacts(deadline), Enumeration::Incomplete(_))
        || p.cleanup_artifacts(deadline).is_ok()
    {
        return Err(SysError::Failed("artifact contract: unsafe path accepted"));
    }

    Ok(())
}

/// Shared swap oracle: refusal has the vnode-change reason, and a fresh
/// inventory still observes the replacement as stale.
#[must_use]
pub fn swap_refused(cleanup: &Result<(), SysError>, inventory: &Enumeration<Vec<String>>) -> bool {
    *cleanup == Err(SysError::Failed("artifact: path changed before unlink"))
        && matches!(inventory, Enumeration::Complete(entries) if !entries.is_empty())
}

#[cfg(test)]
mod contracts {
    use super::*;
    use crate::platform::fake::FakePlatform;
    #[test]
    fn own_path_states_and_unrelated_entries() {
        for state in [
            Artifact::Absent,
            Artifact::Stale,
            Artifact::OwnedLive,
            Artifact::ForeignLive,
            Artifact::Other,
            Artifact::Unknown(SysError::Failed("artifact: socket metadata error")),
        ] {
            let mut p = FakePlatform::new().unwrap();
            p.artifact_states.insert("utun7".into(), state.clone());
            for name in ["utun999.sock", "file", "link", "directory"] {
                p.unrelated_artifacts
                    .insert(name.into(), b"untouched".to_vec());
            }
            let before = p.unrelated_artifacts.clone();
            contract(&mut p, Deadline(u64::MAX), &state).unwrap();
            assert_eq!(p.unrelated_artifacts, before);
            if state.removable().is_err() {
                assert_eq!(p.artifact_states["utun7"], state);
            }
        }
    }
    #[test]
    fn cleanup_visits_stale_names_after_all_blocked_names() {
        let mut p = FakePlatform::new().unwrap();
        p.artifact_states
            .insert("utun1".into(), Artifact::ForeignLive);
        p.artifact_states.insert("utun2".into(), Artifact::Other);
        p.artifact_states.insert("utun3".into(), Artifact::Stale);
        p.artifact_states
            .insert("utun4".into(), Artifact::ForeignInterface);
        let first = Artifact::ForeignLive.removable().unwrap_err();
        assert_eq!(
            p.managed_artifacts(Deadline(u64::MAX)),
            Enumeration::Incomplete(first.clone())
        );
        assert_eq!(p.cleanup_artifacts(Deadline(u64::MAX)), Err(first));
        assert_eq!(p.artifact_states["utun1"], Artifact::ForeignLive);
        assert_eq!(p.artifact_states["utun2"], Artifact::Other);
        assert_eq!(p.artifact_states["utun3"], Artifact::Absent);
        assert_eq!(p.artifact_states["utun4"], Artifact::Absent);
    }
    #[test]
    fn swap_is_refused_and_stale_reappearing_after_release_is_still_known() {
        let mut p = FakePlatform::new().unwrap();
        p.artifact_states.insert("utun7".into(), Artifact::Stale);
        p.artifact_swap = true;
        let result = p.cleanup_artifacts(Deadline(u64::MAX));
        assert!(swap_refused(
            &result,
            &p.managed_artifacts(Deadline(u64::MAX))
        ));
        assert_eq!(p.artifact_states["utun7"], Artifact::Stale);
        p.release_utun(Deadline(u64::MAX)).unwrap();
        contract(&mut p, Deadline(u64::MAX), &Artifact::Stale).unwrap();
    }
}
