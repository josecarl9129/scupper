//! Native pf tools share the ordinary bounded runner and its mutation fence.
use super::{NativePlatform, tool};
use crate::{
    decode::pftoken::{self, Assumption, ReadError},
    platform::{Deadline, SysError, Tool},
};
use sha2::Digest;
use std::{os::fd::AsFd, path::Path, time::Duration};

impl NativePlatform {
    /// Save full adapter mutator attempts before any text interpretation.
    #[cfg(feature = "qualification")]
    pub fn capture_pf_text(&mut self, out: Option<std::path::PathBuf>) {
        self.pf_text_out = out;
        self.pf_contract_capture = false;
    }
    /// Opt in to full anchor adapter text capture without widening PF reference accounting.
    #[cfg(feature = "qualification")]
    pub fn capture_contract_pf_text(&mut self, out: std::path::PathBuf) {
        self.pf_text_out = Some(out);
        self.pf_contract_capture = true;
    }
    #[cfg(feature = "qualification")]
    fn save_pf_text(
        &self,
        build: &crate::decode::pftext::Build,
        args: &[&str],
        result: &tool::ToolResult,
        input: &[u8],
        started_unix_ms: u128,
        started: std::time::Instant,
    ) -> Result<(), String> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let Some(out) = &self.pf_text_out else {
            return Ok(());
        };
        let evidence = crate::qual::Evidence {
            command: crate::decode::pfcapture::command(args),
            stdin: (!input.is_empty()).then(|| String::from_utf8_lossy(input).into_owned()),
            pid: Some(result.pid),
            exit_code: match result.reap {
                crate::platform::runtime::Reap::Status(s) if s.trailing_zeros() >= 7 => {
                    Some((s >> 8) & 255)
                }
                _ => None,
            },
            started_unix_ms,
            elapsed_ms: started.elapsed().as_millis(),
            timed_out: result.timed_out,
            truncated: result.io_failed
                || result.stdout.truncated
                || result.stderr.truncated
                || result.stdin_unsent != 0,
            stdout: String::from_utf8_lossy(&result.stdout.bytes).into_owned(),
            stderr: String::from_utf8_lossy(&result.stderr.bytes).into_owned(),
        };
        let save = || -> Result<(), Box<dyn std::error::Error>> {
            let capture = evidence.pf_text_capture(
                build.as_str(),
                &result.stdout.bytes,
                &result.stderr.bytes,
            )?;
            let name = format!(
                "pf-text-native-{}{}-{}.json",
                if args == [crate::engine::PFCTL, "-E"] {
                    "acquire-"
                } else {
                    ""
                },
                result.pid,
                scupper_darwin::monotonic_raw().as_nanos()
            );
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(out.join(name))?;
            serde_json::to_writer_pretty(&mut file, &capture)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        };
        save().map_err(|error| error.to_string())
    }
    /// Override kernel assumptions only for this qualification instance.
    #[cfg(feature = "qualification")]
    pub fn reference_assumptions(&mut self, assumptions: pftoken::Assumptions) {
        self.pf_assumptions = pftoken::Override::Qualification(assumptions);
    }
    /// Drain actual adapter ioctl slice lengths, including zero-length queries.
    #[cfg(feature = "qualification")]
    #[must_use]
    pub fn reference_capacities(&mut self) -> Vec<usize> {
        self.pf_capacities
            .lock()
            .map_or_else(|_| Vec::new(), |mut sizes| std::mem::take(&mut *sizes))
    }
    /// Reduce enumeration spares for disposable-runner churn only (default 16).
    #[cfg(feature = "qualification")]
    pub fn reference_spare_slots(&mut self, spare: usize) {
        self.pf_spare_slots = spare;
    }
    /// Arm one scenario; the callback runs once after the first capacity is fixed.
    #[cfg(feature = "qualification")]
    pub fn reference_injection(&mut self, inject: pftoken::Injection) {
        use std::sync::atomic::Ordering;
        self.pf_injection_quiescent.store(false, Ordering::Release);
        let quiescent = self.pf_injection_quiescent.clone();
        self.pf_reference_injection = Some(Box::new(move || {
            inject()?;
            quiescent.store(true, Ordering::Release);
            Ok(())
        }));
    }
    /// Drop an armed callback without claiming a running/failed writer is quiescent.
    #[cfg(feature = "qualification")]
    pub fn disarm_reference_injection(&mut self) {
        if self.pf_reference_injection.take().is_some() {
            self.pf_injection_quiescent
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
    /// Qualification retains timeout evidence even when the child is unreaped.
    #[cfg(feature = "qualification")]
    pub fn enable_pf_observed(
        &mut self,
        deadline: Deadline,
    ) -> (Result<crate::platform::PfEnable, SysError>, bool) {
        self.enable_pf_attempt(deadline)
    }
    // One production decision path; qualification only observes the raw timeout.
    pub(super) fn enable_pf_attempt(
        &mut self,
        deadline: Deadline,
    ) -> (Result<crate::platform::PfEnable, SysError>, bool) {
        let attempt = self.pf_attempt(&[crate::engine::PFCTL, "-e"], deadline);
        let timed_out = attempt.as_ref().is_ok_and(|(_, result)| result.timed_out);
        (
            crate::decode::pftext::enable_outcome(
                evidence(&attempt),
                self.pf_assumptions.assumptions(),
            ),
            timed_out,
        )
    }
    /// Failed/unfinished injected writers must be stopped by group restore first.
    #[cfg(feature = "qualification")]
    #[must_use]
    pub fn reference_injection_quiescent(&self) -> bool {
        self.pf_reader.idle()
            && self
                .pf_injection_quiescent
                .load(std::sync::atomic::Ordering::Acquire)
    }
    /// Drain actual adapter copy decisions, including internal full-buffer retries.
    #[cfg(feature = "qualification")]
    #[must_use]
    pub fn reference_copy_decisions(&mut self) -> Vec<pftoken::EnumerationEvent> {
        self.pf_copy_decisions.lock().map_or_else(
            |_| Vec::new(),
            |mut decisions| std::mem::take(&mut *decisions),
        )
    }
    /// Read the OS build before spawning for every native parser and capture.
    pub(super) fn pf_attempt(
        &mut self,
        args: &[&str],
        deadline: Deadline,
    ) -> Result<(crate::decode::pftext::Build, tool::ToolResult), SysError> {
        self.pf_attempt_input(args, &[], deadline)
    }
    pub(super) fn pf_attempt_input(
        &mut self,
        args: &[&str],
        input: &[u8],
        deadline: Deadline,
    ) -> Result<(crate::decode::pftext::Build, tool::ToolResult), SysError> {
        let build = crate::decode::pftext::Build::system()?;
        self.check_pin(Path::new(crate::engine::PFCTL), deadline)?;
        #[cfg(feature = "qualification")]
        let started = std::time::Instant::now();
        #[cfg(feature = "qualification")]
        let started_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        #[cfg_attr(not(feature = "qualification"), allow(unused_mut))]
        let mut result = tool::run(
            &mut self.records,
            Tool::Pfctl,
            Path::new(crate::engine::PFCTL),
            args,
            input,
            1024 * 1024,
            deadline,
        )?;
        // run() returns Err only before spawn. Once spawned, it always returns
        // ToolResult, including unknown/unreaped effects. No engine call can
        // interleave this synchronous runner, so this records actual dispatches.
        self.trace_lazy(|| {
            format!(
                "pfctl:{}:stdin_sha256={:x}",
                args.join(" "),
                sha2::Sha256::digest(input)
            )
        });
        #[cfg(feature = "qualification")]
        if crate::decode::pfcapture::captures_command(args, self.pf_contract_capture) {
            let saved = self.save_pf_text(&build, args, &result, input, started_unix_ms, started);
            crate::decode::pfcapture::record_failure(
                args,
                saved,
                &mut result.io_failed,
                &mut self.pf_capture_failures,
            );
        }
        Ok((build, result))
    }
    /// Drain capture failures into the qualification case detail.
    #[cfg(feature = "qualification")]
    pub fn take_pf_capture_failures(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pf_capture_failures)
    }
    pub(super) fn read_references(
        &mut self,
        deadline: Deadline,
    ) -> Result<Vec<crate::platform::RefLine>, SysError> {
        if self.pf_assumptions.assumptions().pf_token_layout != Assumption::Established {
            return Err(SysError::Failed("pf token layout unqualified"));
        }
        let end = Duration::from_secs(deadline.0);
        #[cfg(feature = "qualification")]
        let capacities = self.pf_capacities.clone();
        #[cfg(feature = "qualification")]
        let spare = self.pf_spare_slots;
        #[cfg(feature = "qualification")]
        let decisions = self.pf_copy_decisions.clone();
        #[cfg(feature = "qualification")]
        let injection = self.pf_reference_injection.take();
        let result = self.pf_reader.read(
            end.saturating_sub(scupper_darwin::monotonic_raw()),
            move || {
                let fd =
                    scupper_darwin::pf_open().map_err(|_| SysError::Failed("pf token open"))?;
                let read = |bytes: &mut [u8]| {
                    #[cfg(feature = "qualification")]
                    capacities
                        .lock()
                        .map_err(|_| ReadError::Other)?
                        .push(bytes.len());
                    scupper_darwin::pf_starters(fd.as_fd(), bytes).map_err(|e| {
                        if e == rustix::io::Errno::NOENT {
                            ReadError::Noent
                        } else {
                            ReadError::Other
                        }
                    })
                };
                let expired = || scupper_darwin::monotonic_raw() >= end;
                #[cfg(feature = "qualification")]
                {
                    pftoken::enumerate_with_injection(
                        read,
                        expired,
                        spare,
                        |classification| {
                            if let Ok(mut decisions) = decisions.lock() {
                                decisions.push(classification);
                            }
                        },
                        || injection.map_or(Ok(()), |inject| inject()),
                    )
                }
                #[cfg(not(feature = "qualification"))]
                pftoken::enumerate(read, expired)
            },
        );
        if scupper_darwin::monotonic_raw() >= end {
            return Err(SysError::TimedOut);
        }
        result
    }
}
/// Borrow native capture fields without making any outcome decision.
pub(super) fn evidence(
    attempt: &Result<(crate::decode::pftext::Build, tool::ToolResult), SysError>,
) -> crate::decode::pftext::Attempt<'_> {
    attempt
        .as_ref()
        .map(|(build, result)| {
            (
                build,
                crate::decode::pftext::ToolEvidence::from_output(
                    result.pid,
                    result.reap,
                    &result.stdout,
                    &result.stderr,
                    result.timed_out,
                    result.io_failed,
                    result.stdin_unsent,
                ),
            )
        })
        .map_err(Clone::clone)
}

/// The deadline is shared across all inventory/rules/extra-class reads and flushes.
pub(super) struct AnchorSession<'a> {
    pub platform: &'a mut NativePlatform,
    pub deadline: Deadline,
}
impl crate::decode::pfanchor::Commands for AnchorSession<'_> {
    fn build(&self) -> Result<crate::decode::pftext::Build, SysError> {
        crate::decode::pftext::Build::system()
    }
    fn kernel_children(&mut self, path: &str) -> Result<Option<Vec<String>>, SysError> {
        let result = (|| {
            if !crate::decode::pfanchor::kernel_census_reviewed(&self.build()?) {
                return Err(SysError::Unknown);
            }
            self.platform.expired(self.deadline)?;
            let end = Duration::from_secs(self.deadline.0);
            let path = path.to_owned();
            let result = self.platform.pf_reader.read(
                end.saturating_sub(scupper_darwin::monotonic_raw()),
                move || scupper_darwin::pf_rulesets(&path, 64).map_err(|_| SysError::Unknown),
            );
            self.platform.expired(self.deadline)?;
            result.map_err(|error| match error {
                SysError::TimedOut => SysError::TimedOut,
                _ => SysError::Unknown,
            })
        })();
        self.platform
            .trace_lazy(|| format!("pf_kernel_children:{path}:{result:?}"));
        result
    }
    fn emergency_load(&mut self, args: &[&str], input: &[u8]) -> Result<i32, SysError> {
        let command_line: Vec<_> = std::iter::once(crate::engine::PFCTL)
            .chain(args.iter().copied())
            .collect();
        let attempt = self
            .platform
            .pf_attempt_input(&command_line, input, self.deadline);
        let status = (|| {
            let (_, raw) = evidence(&attempt)?;
            self.platform.expired(self.deadline)?;
            crate::decode::pftext::status(&raw)
        })();
        self.platform
            .trace_lazy(|| format!("anchor_emergency_load:status:{status:?}:result:Unknown"));
        status
    }
    fn call(
        &mut self,
        op: crate::decode::pfanchor::Operation,
        args: &[&str],
        input: &[u8],
    ) -> Result<crate::decode::pfanchor::Text, SysError> {
        self.platform.anchor_command(op, args, input, self.deadline)
    }
}
impl NativePlatform {
    pub(super) fn anchor_command(
        &mut self,
        op: crate::decode::pfanchor::Operation,
        args: &[&str],
        input: &[u8],
        deadline: Deadline,
    ) -> Result<crate::decode::pfanchor::Text, SysError> {
        let command_line: Vec<_> = std::iter::once(crate::engine::PFCTL)
            .chain(args.iter().copied())
            .collect();
        let attempt = self.pf_attempt_input(&command_line, input, deadline);
        let result = (|| {
            let (build, raw) = evidence(&attempt)?;
            self.expired(deadline)?;
            let rc = crate::decode::pftext::status(&raw)?;
            crate::decode::pfanchor::qualified(
                build,
                op,
                crate::platform::foreign_class(args),
                rc,
                raw.stdout,
                raw.stderr,
            )
        })();
        #[cfg(feature = "qualification")]
        self.trace_lazy(|| {
            format!(
                "anchor_evidence:{op:?}:complete:{}",
                evidence(&attempt)
                    .is_ok_and(|(_, raw)| crate::decode::pftext::status(&raw).is_ok())
                    && !matches!(&result, Err(SysError::TimedOut))
            )
        });
        self.trace_lazy(|| format!("anchor:{op:?}:{result:?}"));
        result
    }
}
