//! Typed, owned Darwin system interfaces. Empty on other operating systems.
//! All foreign calls are confined to the private `sys` module (ADR 0034).

#[cfg(any(target_os = "macos", test))]
mod rules;

#[cfg(any(target_os = "macos", test))]
mod pf_rulesets;

#[cfg(any(target_os = "macos", test))]
mod uapi_metadata;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod sys;

#[cfg(target_os = "macos")]
pub use sys::{
    CONTROL_FIELDS, CTLIOCGINFO, DIOCGETSTARTERS, FSTORE_FIELDS, FSTORE_SIZE, FULLFSYNC_COMMAND,
    FdAction, IDENTIFIER_FIELDS, IDENTIFIER_SIZE, KINFO_PROC_FIELDS, KINFO_PROC_SIZE, KProc,
    LOCAL_PEERPID, Launch, MAXCOMLEN, NOW_CLOCK_ID, P_TRANSLATED, PF_TOKEN_FIELDS, PF_TOKEN_SIZE,
    PF_TOKENS_FIELDS, PF_TOKENS_SIZE, ProcError, SOL_LOCAL, SPAWN_ENV, SignalOutcome, SocketSo,
    Spawned, UAPI_PATH_CAP, UPTIME_CLOCK_ID, UTUN_ENV, UTUN_FIELDS, UtunHandle, Wait,
    check_sigchld, full_sync, high_fd, interface_index, kill_checked, local_peerpid, monotonic_raw,
    nonblocking_pipe, own_socket_so, pf_open, pf_rulesets, pf_starters, poll_pipes, preallocate,
    proc_identifier, proc_pidpath, proc_uid, spawn, spawn_guard, spawn_launch,
    sysctl_kern_proc_all, sysctl_kern_proc_pid, sysctl_string, uapi_connect,
    uapi_read_until_blank_line, uapi_write_all, uptime_raw, utun_create,
};

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::sysctl_string;
    use rustix::io::Errno;

    #[test]
    fn osversion_is_a_nonempty_string() -> Result<(), Errno> {
        assert_ne!(sysctl_string("kern.osversion")?, "");
        Ok(())
    }

    #[test]
    fn unknown_name_returns_noent() {
        assert_eq!(
            sysctl_string("kern.scupper_nonexistent_qualification_oid"),
            Err(Errno::NOENT)
        );
    }

    #[test]
    fn interior_nul_returns_inval() {
        assert_eq!(sysctl_string("kern.osversion\0ignored"), Err(Errno::INVAL));
    }

    #[test]
    fn integer_oid_is_rejected_as_a_string() {
        assert_eq!(sysctl_string("hw.ncpu"), Err(Errno::INVAL));
    }
}

#[cfg(all(target_os = "macos", feature = "qualification"))]
pub use sys::{
    DIOCGETRULESET, DIOCGETRULESETS, PF_RULESET_ALIGNMENT, PF_RULESET_ARRAY_LENGTHS,
    PF_RULESET_FIELD_ALIGNMENTS, PF_RULESET_FIELD_SIZES, PF_RULESET_FIELDS, PF_RULESET_SIZE,
    proc_fds, proc_socket_fds, qual_inheritable_fd, qual_ipv4_bound_interface, qual_pf_rulesets,
    qual_pf_rulesets_with_cap, qual_sigchld_refusals, qual_signal_kill, qual_spawn_uapi,
    qual_uapi_key, qual_utun_unit, socket_so, spawn_signal_probe,
};

#[cfg(all(target_os = "macos", feature = "qualification"))]
pub use pf_rulesets::PF_RULESET_PROVENANCE;
