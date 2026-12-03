//! One authenticated UAPI connection per operation, never cached or retried.
//! XNU `LOCAL_PEERPID` is the socket's `last_pid`: the last process to touch it,
//! rather than exclusive ownership. Accepted sockets inherit the listener's
//! `last_pid`. This residual is accepted for the trusted, pinned-child model.
use super::{NativePlatform, SysError, child_process, child_version};
use crate::{
    decode::uapi,
    platform::{Deadline, Setting},
};
use std::{
    os::fd::{AsFd, OwnedFd},
    path::Path,
    time::Duration,
};

const NO_MATERIAL: SysError = SysError::Failed("uapi material: no install record before 5a3");
impl NativePlatform {
    #[cfg(feature = "qualification")]
    pub(crate) fn uapi_child_alive(&self, child: &crate::platform::Child) -> bool {
        child_process(child).is_ok()
            && self.utun.as_ref().is_some_and(|held| {
                child_version(child.pid).is_ok_and(|version| Some(version) == held.version)
            })
    }

    fn uapi_open(&self, generation: Option<u64>, deadline: Deadline) -> Result<OwnedFd, SysError> {
        self.uapi_material.as_ref().ok_or(NO_MATERIAL)?;
        let held = self
            .utun
            .as_ref()
            .ok_or(SysError::Failed("uapi: no held utun"))?;
        let child = self
            .records
            .history
            .iter()
            .find(|c| c.pid == held.pid && c.generation == held.generation)
            .ok_or(SysError::Failed("uapi: child record"))?;
        if !self.records.children.iter().any(|c| c.pid() == held.pid) {
            return Err(SysError::Failed("uapi: child not owned"));
        }
        if generation.is_some_and(|g| g != held.generation) {
            return Err(SysError::Failed("uapi: generation"));
        }
        let path = Path::new("/var/run/wireguard").join(format!("{}.sock", held.handle.name()));
        self.trace_call("uapi:connect");
        let fd = scupper_darwin::uapi_connect(&path, Duration::from_secs(deadline.0))
            .map_err(io_error)?;
        self.trace_call("uapi:peerpid");
        let peer = scupper_darwin::local_peerpid(fd.as_fd()).map_err(io_error)?;
        if u32::try_from(peer).ok() != Some(held.pid) {
            return Err(SysError::Failed("uapi: peer pid"));
        }
        self.trace_call("uapi:child-recheck");
        child_process(child)?;
        if Some(child_version(held.pid)?) != held.version {
            return Err(SysError::Failed("uapi: child version"));
        }
        if scupper_darwin::monotonic_raw() >= Duration::from_secs(deadline.0) {
            return Err(SysError::TimedOut);
        }
        Ok(fd)
    }
    pub(super) fn uapi_configure(
        &self,
        setting: &Setting,
        deadline: Deadline,
    ) -> Result<(), SysError> {
        // Material gating precedes even malformed marker validation.
        let material = self.uapi_material.as_ref().ok_or(NO_MATERIAL)?;
        let Setting::Uapi(generation) = setting else {
            return Err(SysError::Failed("uapi: marker"));
        };
        let fd = self.uapi_open(Some(*generation), deadline)?;
        let request = uapi::render_set(material);
        self.trace_call("uapi:write");
        scupper_darwin::uapi_write_all(fd.as_fd(), &request, Duration::from_secs(deadline.0))
            .map_err(io_error)?;
        let reply = scupper_darwin::uapi_read_until_blank_line(
            fd.as_fd(),
            uapi::ERRNO_CAP,
            Duration::from_secs(deadline.0),
        )
        .map_err(io_error)?;
        let errno = uapi::parse_errno(&reply).map_err(|_| SysError::Failed("uapi: errno reply"))?;
        if errno != 0 {
            return Err(SysError::Failed("uapi: nonzero errno"));
        }
        Ok(())
    }
    pub(super) fn uapi_read(&self, deadline: Deadline) -> Result<Option<Setting>, SysError> {
        let material = self.uapi_material.as_ref().ok_or(NO_MATERIAL)?;
        let fd = self.uapi_open(None, deadline)?;
        scupper_darwin::uapi_write_all(fd.as_fd(), b"get=1\n\n", Duration::from_secs(deadline.0))
            .map_err(io_error)?;
        let reply = scupper_darwin::uapi_read_until_blank_line(
            fd.as_fd(),
            uapi::GET_CAP,
            Duration::from_secs(deadline.0),
        )
        .map_err(io_error)?;
        let view = uapi::parse_get(&reply).map_err(|_| SysError::Failed("uapi: get reply"))?;
        self.trace_call(if view.listen_port_present() {
            "uapi:get-listen-port-present"
        } else {
            "uapi:get-listen-port-absent"
        });
        let generation = self
            .utun
            .as_ref()
            .ok_or(SysError::Failed("uapi: no held utun"))?
            .generation;
        Ok(uapi::matches(&view, material).then_some(Setting::Uapi(generation)))
    }
}
#[allow(clippy::needless_pass_by_value)] // map_err consumes the I/O error without rendering it.
fn io_error(error: std::io::Error) -> SysError {
    if error.kind() == std::io::ErrorKind::TimedOut {
        SysError::TimedOut
    } else if error.kind() == std::io::ErrorKind::ConnectionRefused {
        SysError::Failed("uapi: connection refused")
    } else {
        SysError::Failed("uapi: socket I/O")
    }
}

#[cfg(all(test, feature = "qualification"))]
mod tests {
    use super::*;
    use crate::{
        native::Paths,
        platform::{ConfigKey, Platform},
    };
    #[test]
    fn material_and_held_utun_precede_any_connection() -> Result<(), Box<dyn std::error::Error>> {
        let mut p = NativePlatform::new(Paths::qualification("/qualification-uapi".into()))?;
        assert_eq!(
            p.configure(ConfigKey::Uapi, &Setting::Uapi(1), Deadline(u64::MAX)),
            Err(NO_MATERIAL)
        );
        assert_eq!(
            p.read_config(ConfigKey::Uapi, Deadline(u64::MAX)),
            Err(NO_MATERIAL)
        );
        let material = uapi::UapiMaterial::new(
            zeroize::Zeroizing::new([1; 32]),
            [2; 32],
            "127.0.0.1:1".parse()?,
            vec![],
            0,
            0,
        )?;
        p = p.with_uapi_material(material);
        assert_eq!(
            p.configure(ConfigKey::Uapi, &Setting::Uapi(1), Deadline(u64::MAX)),
            Err(SysError::Failed("uapi: no held utun"))
        );
        assert_eq!(
            p.read_config(ConfigKey::Uapi, Deadline(u64::MAX)),
            Err(SysError::Failed("uapi: no held utun"))
        );
        assert!(!p.call_trace().iter().any(|step| step == "uapi:connect"));
        Ok(())
    }
}
