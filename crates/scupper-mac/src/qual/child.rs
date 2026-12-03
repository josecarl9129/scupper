//! Direct fd-3 handoff and helper-owned reservation qualification.
use super::super::child_check::{self, Step};
use super::tool::{
    append, check_socket_layout, deadline, ensure, fixture, journal_child, journal_platform,
    journal_wireguard_path, pin, platform, prepare_wireguard_directory,
};
use super::{
    CaseResult, Result, Verdict, executable_sha256, fs, json, require_ack, save_case, write_json,
};
use crate::{
    native::{NativePlatform, Paths},
    platform::{Child, Platform, SpawnAttributes, SysError},
};
use scupper_core::mac::TunnelGeneration;
use serde_json::Value;
use std::{
    os::fd::{AsFd, AsRawFd},
    os::unix::fs::{DirBuilderExt, FileTypeExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

#[path = "child_artifacts.rs"]
mod artifacts;

const IDS: &[&str] = &[
    "A",
    "B",
    "C",
    "D",
    "E",
    "F",
    "G",
    "H",
    "I",
    "J",
    "K",
    "L",
    "M",
    "N",
    "O",
    "P",
    "P-CORRUPT",
    "OWNED-LIVE",
    "ERROR",
    "NO-LISTENER",
    "STALE",
    "WRONG-PATH",
    "INDEPENDENT",
    "EMPTY",
];
fn attributes() -> SpawnAttributes {
    SpawnAttributes {
        default_signals: true,
        empty_signal_mask: true,
        cloexec_default: true,
        synchronous: true,
    }
}
struct Session {
    p: NativePlatform,
}
impl Drop for Session {
    fn drop(&mut self) {
        for child in self.p.spawned_children().to_vec() {
            let _ = self
                .p
                .kill_process(child.pid, child.start_time, deadline(2));
        }
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            let _ = self.p.reap_children(deadline(1));
            if self.p.release_utun(deadline(1)).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        for child in self.p.spawned_children() {
            if scupper_darwin::sysctl_kern_proc_pid(child.pid).is_ok_and(|p| p.is_none()) {
                let socket = Path::new("/var/run/wireguard").join(format!("{}.sock", child.utun));
                if fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
                    let _ = fs::remove_file(socket);
                }
            }
        }
    }
}
struct Rows {
    values: Vec<Value>,
    results: Vec<CaseResult>,
}
impl Rows {
    fn emit(&mut self, out: &Path, id: &str, ok: bool, raw: Value, detail: &str) -> Result<()> {
        self.record(out, id, if ok { "pass" } else { "fail" }, raw, detail)
    }
    #[allow(clippy::needless_pass_by_value)] // The row owns its raw JSON snapshot.
    fn record(
        &mut self,
        out: &Path,
        id: &str,
        status: &str,
        raw: Value,
        detail: &str,
    ) -> Result<()> {
        let case = format!("Q-CHILD-{id}");
        let row = json!({"id":case,"status":status,"raw":raw});
        if let Some(previous) = self.values.iter_mut().find(|r| r["id"] == case) {
            *previous = row;
        } else {
            self.values.push(row);
        }
        write_json(out, "child-rows.json", &self.values)?;
        let result = CaseResult {
            case,
            binary_sha256: executable_sha256()?,
            elapsed_ms: None,
            iterations: if id == "G" && status != "env_error" {
                1000
            } else {
                u32::from(status != "env_error")
            },
            verdict: match status {
                "pass" => Verdict::AssumptionHolds,
                "fail" => Verdict::ContractViolation,
                _ => Verdict::Inconclusive,
            },
            detail: detail.into(),
            evidence: vec![],
        };
        if let Some(previous) = self.results.iter_mut().find(|r| r.case == result.case) {
            *previous = result;
        } else {
            self.results.push(result);
        }
        Ok(())
    }
}
pub(super) fn run(out: &Path) -> Result<()> {
    let started = Instant::now();
    require_ack(out)?;
    check_socket_layout(out)?;
    prepare_wireguard_directory(out)?;
    append(out, &json!({"kind":"r4-tree","path":fixture(out)}))?;
    fs::DirBuilder::new().mode(0o700).create(fixture(out))?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(fixture(out).join("valid"))?;
    let (service, record) = super::tool::launch_job(out, "child", false)?;
    let passed = record["finished"] == true && record["failed"] == false;
    let failure = super::super::progress::child_failure(&record);
    if !passed {
        eprintln!("{failure}");
    }
    let stop = super::invoke("/bin/launchctl", &["bootout", &service]);
    ensure(stop.complete(), "child worker bootout failed")?;
    let restored = artifacts::restore_case(out)?;
    write_json(
        out,
        "child-timing.json",
        &json!({"wall_seconds":started.elapsed().as_secs_f64()}),
    )?;
    ensure(passed && restored, &failure)
}
pub(super) fn worker(out: &Path) -> Result<()> {
    let started = Instant::now();
    let mut rows = Rows {
        values: vec![],
        results: vec![],
    };
    let main = real(out, &mut rows);
    for (id, binary) in [
        ("NO-LISTENER", "tool-child"),
        ("STALE", "child-stale"),
        ("WRONG-PATH", "child-wrong-path"),
        ("INDEPENDENT", "child-independent"),
        ("EMPTY", "child-empty"),
        ("G", "child-churn"),
    ] {
        if let Err(error) = negative(out, &mut rows, id, binary) {
            rows.record(
                out,
                id,
                "fail",
                json!({"error":error.to_string()}),
                &format!("error={error}"),
            )?;
        }
    }
    let artifacts_failed = artifacts::worker(out, &mut rows)?;
    let main_error = main.as_ref().err().map(|e| super::redact(&e.to_string()));
    for id in IDS {
        if !rows
            .values
            .iter()
            .any(|r| r["id"] == format!("Q-CHILD-{id}"))
        {
            rows.record(
                out,
                id,
                "env_error",
                json!({"reason":main_error}),
                &child_check::prerequisite_detail(
                    main_error
                        .as_deref()
                        .unwrap_or("main completed without case"),
                ),
            )?;
        }
    }
    // Publish only the final result after cleanup and any replacement row.
    for result in &rows.results {
        save_case(out, result)?;
    }
    let uapi_failed = super::uapi::worker(out)?;
    let failed = artifacts_failed
        || uapi_failed
        || main.is_err()
        || rows.values.iter().any(|r| r["status"] != "pass");
    write_json(
        out,
        "tool-worker-child.json",
        &json!({"finished":true,"failed":failed,"main_error":main_error,"wall_seconds":started.elapsed().as_secs_f64()}),
    )
}
fn child(p: &NativePlatform) -> Result<Child> {
    p.spawned_children()
        .last()
        .cloned()
        .ok_or_else(|| "child record absent".into())
}
fn busy(unit: u32) -> bool {
    matches!(
        scupper_darwin::qual_utun_unit(unit),
        Err(rustix::io::Errno::BUSY)
    )
}
fn terminate(p: &mut NativePlatform, c: &Child) -> Result<()> {
    p.kill_process(c.pid, c.start_time, deadline(2))?;
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        p.reap_children(deadline(1))?;
        if scupper_darwin::sysctl_kern_proc_pid(c.pid)?.is_none() {
            return Ok(());
        }
        ensure(
            Instant::now() < until,
            "child not reaped within two seconds",
        )?;
        thread::sleep(Duration::from_millis(5));
    }
}
#[allow(clippy::too_many_lines)] // Ordered lifetime measurements share one real handoff.
fn real(out: &Path, rows: &mut Rows) -> Result<()> {
    let wg = std::env::current_exe()?.with_file_name("wireguard-go");
    let mut session = Session {
        p: journal_platform(
            out,
            NativePlatform::new(Paths::qualification(fixture(out).join("valid")))?
                .with_pins(vec![pin(&wg)?, pin(Path::new("/sbin/pfctl"))?], wg.clone()),
        ),
    };
    let p = &mut session.p;
    let pinned_image = p.image_uuid(&wg, deadline(2))?;
    // The journaled worker/job covers the group until the child PID is known.
    journal_child(out, std::process::id())?;
    let spawned = p.spawn(TunnelGeneration::new(1)?, attributes(), deadline(10));
    let c = child(p)?;
    journal_child(out, c.pid)?;
    let fd3 = scupper_darwin::socket_so(c.pid, 3)?;
    let source =
        scupper_darwin::own_socket_so(p.qualification_utun().ok_or("utun handle absent")?.as_fd())?;
    let observed_path = scupper_darwin::proc_pidpath(c.pid)?;
    let record = scupper_darwin::sysctl_kern_proc_pid(c.pid)?.ok_or("child absent")?;
    let image = crate::decode::image::identifier(&scupper_darwin::proc_identifier(c.pid)?)?
        .image
        .uuid;
    let helper_pid = std::process::id();
    let direct =
        observed_path == wg && record.ppid == i32::try_from(helper_pid)? && image == pinned_image;
    rows.emit(out, "A", spawned.is_ok() && direct && fd3.is_utun() && !fd3.cloexec && source.cloexec,
        json!({"direct":direct,"observed_path":observed_path,"pinned_path":wg,"ppid":record.ppid,"helper_pid":helper_pid,"image":image,"pinned_image":pinned_image,"source_reader_cloexec":source.cloexec,"fd":3,"cloexec":fd3.cloexec,"spawn_ok":spawned.is_ok(),"pid":c.pid,"utun_socket":fd3.is_utun()}),
        &format!("direct={direct} fd=3 cloexec={} source_reader_cloexec={} spawn_ok={}",fd3.cloexec,source.cloexec,spawned.is_ok()))?;
    let (so, unit, source_fd, source_cloexec) = {
        let held = p.qualification_utun().ok_or("utun handle absent")?;
        (
            held.so(),
            held.unit(),
            held.as_fd().as_raw_fd(),
            rustix::io::fcntl_getfd(held.as_fd())?.contains(rustix::io::FdFlags::CLOEXEC),
        )
    };
    let sockets = scupper_darwin::proc_socket_fds(c.pid)?
        .into_iter()
        .map(|fd| scupper_darwin::socket_so(c.pid, fd))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let utuns: Vec<_> = sockets.iter().filter(|s| s.is_utun()).collect();
    let independent = scupper_darwin::utun_create()?;
    // Isolate the kernel identity comparison from unit/name checks using a real
    // independent socket's identity as the expected value. fd reads stay real.
    p.qualification_utun_so(Some(independent.so()));
    let mismatch = p.identity(&c, deadline(2));
    let mismatch_rejected = matches!(
        mismatch,
        Err(SysError::Failed("native: utun socket identity mismatch"))
    );
    let mismatch_error = mismatch.err().map(|e| format!("{e:?}"));
    p.qualification_utun_so(None);
    let identity_ok = p.identity(&c, deadline(2)).is_ok();
    let mut identity_failures = std::collections::BTreeMap::<String, u32>::new();
    let repeated_start = Instant::now();
    for _ in 0..1000 {
        if let Err(error) = p.identity(&c, deadline(2)) {
            *identity_failures.entry(format!("{error:?}")).or_default() += 1;
        }
        thread::sleep(Duration::from_millis(3));
    }
    rows.emit(out, "B", !utuns.is_empty() && utuns.iter().all(|s| s.so == so && s.unit == unit)
        && identity_failures.is_empty() && mismatch_rejected && identity_ok && independent.so() != so && source_fd >= 10 && source_cloexec,
        json!({"identity_attempts":1000,"identity_failures":identity_failures,"identity_observed_ms":repeated_start.elapsed().as_millis(),"substituted_so_error":mismatch_error,"matches":utuns.len(),"unit":unit,"all_equal":utuns.iter().all(|s|s.so==so && s.unit==unit),"identity_ok":identity_ok,"independent_so_differs":independent.so()!=so,"substituted_so_rejected":mismatch_rejected,"source_fd":source_fd,"source_cloexec":source_cloexec,"helper_so":so,"independent_so":independent.so(),"sockets":utuns.iter().map(|s|json!({"so":s.so,"unit":s.unit,"kind":s.kind,"family":s.family})).collect::<Vec<_>>()}),
        &format!("matches={} unit={unit} identity_ok={identity_ok} substituted_so_rejected={mismatch_rejected}",utuns.len()))?;
    drop(independent);
    let ebusy = busy(unit);
    rows.emit(
        out,
        "C",
        ebusy,
        json!({"unit":unit,"ebusy":ebusy}),
        &format!("unit={unit} ebusy={ebusy}"),
    )?;
    let release = p.release_utun(deadline(2));
    let release_rejected = matches!(
        release,
        Err(SysError::Failed("native: child may hold utun"))
    );
    let release_error = release.err().map(|e| format!("{e:?}"));
    journal_child(out, std::process::id())?;
    let second = p.spawn(TunnelGeneration::new(2)?, attributes(), deadline(2));
    let second_rejected = matches!(second, Err(SysError::Failed("native: utun already held")));
    let second_error = second.err().map(|e| format!("{e:?}"));
    let retained_identity = p.identity(&c, deadline(2)).is_ok();
    rows.emit(out, "H", release_rejected && second_rejected && retained_identity,
        json!({"release_error":release_error,"second_spawn_error":second_error,"live_release_rejected":release_rejected,"second_spawn_rejected":second_rejected,"retained_identity":retained_identity}),
        &format!("live_release_rejected={release_rejected} second_spawn_rejected={second_rejected} retained_identity={retained_identity}"))?;
    let own = p.incarnation();
    // Keep E snapshots before and after F, but defer an initial error to E.
    let census = group_members(own.pgid).map_err(|e| format!("initial group census: {e}"));
    child_check::finish(
        &mut (p, rows),
        |(p, rows), step| match step {
            Step::F => measure_f(out, rows, p, &c),
            Step::E => measure_e(
                out,
                rows,
                own.pid,
                own.pgid,
                &c,
                census.as_ref().map_err(String::as_str)?,
            ),
            Step::Terminate => terminate(p, &c).map_err(|e| format!("terminate/reap: {e}").into()),
            Step::D => measure_d(out, rows, p, &c, unit),
        },
        |(_, rows), id, reason| {
            rows.record(
                out,
                id,
                "env_error",
                json!({"reason":reason}),
                &child_check::prerequisite_detail(reason),
            )
        },
    )
}

fn group_members(pgid: u32) -> Result<Vec<i32>> {
    let mut members: Vec<_> = scupper_darwin::sysctl_kern_proc_all()?
        .into_iter()
        .filter(|r| u32::try_from(r.pgid).ok() == Some(pgid))
        .map(|r| r.pid)
        .collect();
    members.sort_unstable();
    Ok(members)
}

fn measure_f(out: &Path, rows: &mut Rows, p: &mut NativePlatform, c: &Child) -> Result<()> {
    let (tool_pid, tool_fds, utun_inherited, sentinel_fd) = pfctl_census(out, p)?;
    let identity = p.identity(c, deadline(2));
    let retained_identity = identity.is_ok();
    let identity_error = identity.err().map(|e| e.to_string());
    rows.emit(out, "F", !utun_inherited && !tool_fds.contains(&sentinel_fd) && retained_identity,
        json!({"path":"/sbin/pfctl","pid":tool_pid,"fds":tool_fds,"sentinel_fd":sentinel_fd,"utun_inherited":utun_inherited,"retained_identity":retained_identity,"identity_error":identity_error}),
        &format!("path=/sbin/pfctl fds={tool_fds:?} sentinel_fd={sentinel_fd} utun_inherited={utun_inherited} retained_identity={retained_identity} identity_error={identity_error:?}"))
}

fn measure_e(
    out: &Path,
    rows: &mut Rows,
    helper: u32,
    group: u32,
    c: &Child,
    census: &[i32],
) -> Result<()> {
    let mut expected = vec![i32::try_from(helper)?, i32::try_from(c.pid)?];
    expected.sort_unstable();
    let all = scupper_darwin::sysctl_kern_proc_all()
        .map_err(|e| format!("late group/descendant census: {e}"))?;
    let descendants = descendants(&all, helper);
    let late_group: Vec<_> = all
        .iter()
        .filter(|r| u32::try_from(r.pgid).ok() == Some(group))
        .map(|r| r.pid)
        .collect();
    let late_ok = descendants == vec![i32::try_from(c.pid)?]
        && late_group.len() == 2
        && expected.iter().all(|pid| late_group.contains(pid));
    let late_records: Vec<_> = all
        .iter()
        .filter(|r| late_group.contains(&r.pid))
        .map(|r| json!({"pid":r.pid,"ppid":r.ppid,"pgid":r.pgid,"stat":r.stat}))
        .collect();
    rows.emit(out, "E", census == expected && late_ok,
        json!({"members":census,"expected":expected,"late_members":late_group,"descendants":descendants,"child_pid":c.pid,"helper_pid":helper,"helper_pgid":group,"late_records":late_records}),
        &format!("members={census:?} expected={expected:?} late_members={late_group:?} descendants={descendants:?}"))
}

// Called only after the termination step has confirmed that the child is reaped.
fn measure_d(
    out: &Path,
    rows: &mut Rows,
    p: &mut NativePlatform,
    c: &Child,
    unit: u32,
) -> Result<()> {
    let dead_identity = p.identity(c, deadline(2));
    let identity_error = matches!(dead_identity, Err(SysError::Failed("native: child gone")));
    let identity_error_reason = dead_identity.err().map(|e| format!("{e:?}"));
    let held_present = scupper_darwin::interface_index(&c.utun).is_ok();
    let held_busy = busy(unit);
    let start = Instant::now();
    p.release_utun(deadline(2))
        .map_err(|e| format!("release_utun: {e}"))?;
    while scupper_darwin::interface_index(&c.utun).is_ok()
        && start.elapsed() < Duration::from_secs(2)
    {
        thread::sleep(Duration::from_millis(5));
    }
    let gone = scupper_darwin::interface_index(&c.utun).is_err();
    rows.emit(out, "D", identity_error && held_present && held_busy && gone && start.elapsed() <= Duration::from_secs(2),
        json!({"identity_error_reason":identity_error_reason,"identity_error":identity_error,"held_present":held_present,"held_ebusy":held_busy,"gone":gone,"release_ms":start.elapsed().as_millis()}),
        &format!("identity_error={identity_error} held_present={held_present} held_ebusy={held_busy} gone={gone} release_ms={}",start.elapsed().as_millis()))?;
    Ok(())
}
#[allow(clippy::too_many_lines)] // One fixture owns its observation and cleanup.
fn negative(out: &Path, rows: &mut Rows, id: &str, binary: &str) -> Result<()> {
    let path = std::env::current_exe()?.with_file_name(binary);
    let mut session = Session {
        p: platform(out, &path)?,
    };
    let p = &mut session.p;
    if id == "WRONG-PATH" {
        journal_wireguard_path(out, Path::new("/var/run/wireguard/utun999999.sock"))?;
    }
    journal_child(out, std::process::id())?;
    let outcome = p.spawn(TunnelGeneration::new(3)?, attributes(), deadline(2));
    let spawn_error = outcome.as_ref().err().map(|e| format!("{e:?}"));
    let c = child(p)?;
    journal_child(out, c.pid)?;
    let socket_path = PathBuf::from(format!("/var/run/wireguard/{}.sock", c.utun));
    let wrong_path = PathBuf::from("/var/run/wireguard/utun999999.sock");
    thread::sleep(Duration::from_millis(100));
    let alive = scupper_darwin::sysctl_kern_proc_pid(c.pid)?.is_some_and(|r| r.stat != 5);
    let inode = fs::symlink_metadata(&socket_path).is_ok_and(|m| m.file_type().is_socket());
    let held_so = p
        .qualification_utun()
        .ok_or("negative fixture handle absent")?
        .so();
    // fd 3 is stable even in G; fd 200 is its stable foreign utun.
    let shared = scupper_darwin::socket_so(c.pid, 3).is_ok_and(|s| s.is_utun() && s.so == held_so);
    let foreign =
        scupper_darwin::socket_so(c.pid, 200).is_ok_and(|s| s.is_utun() && s.so != held_so);
    let observed = scupper_darwin::proc_socket_fds(c.pid)?
        .into_iter()
        .filter_map(|fd| scupper_darwin::socket_so(c.pid, fd).ok())
        .filter(scupper_darwin::SocketSo::is_utun)
        .collect::<Vec<_>>();
    let wrong_listener = if id == "WRONG-PATH" {
        // The same strict child listener reader is exposed through an owned
        // record by NativePlatform; a wrong path must actually be accepting.
        p.qualification_listener(&c, &wrong_path)?
    } else {
        false
    };
    let positive = alive
        && match id {
            "NO-LISTENER" => !inode && shared,
            "STALE" => inode && shared,
            "WRONG-PATH" => !inode && shared && wrong_listener,
            "INDEPENDENT" => {
                inode && !observed.is_empty() && observed.iter().all(|s| s.so != held_so)
            }
            "G" => inode && shared && foreign,
            _ => inode && observed.is_empty(),
        };
    let identity_expected = matches!(id, "NO-LISTENER" | "STALE" | "WRONG-PATH");
    let mut successes = 0;
    let mut reasons = std::collections::BTreeMap::<String, u32>::new();
    let mut race_refusals = 0;
    let mut socket_refusals = 0;
    let attempts = if id == "G" { 1000 } else { 1 };
    for _ in 0..attempts {
        match p.identity(&c, deadline(2)) {
            Ok(_) => successes += 1,
            Err(error) => {
                *reasons.entry(format!("{error:?}")).or_default() += 1;
                if matches!(
                    error,
                    SysError::Failed(
                        "native: child fd inventory"
                            | "native: child socket observation"
                            | "native: child socket changed"
                    )
                ) {
                    race_refusals += 1;
                }
                if matches!(
                    error,
                    SysError::Failed(
                        "native: child fd inventory"
                            | "native: child socket observation"
                            | "native: child socket changed"
                            | "native: child utun sockets empty"
                            | "native: utun socket identity mismatch"
                    )
                ) {
                    socket_refusals += 1;
                }
            }
        }
    }
    let spawn_refused = match id {
        "NO-LISTENER" | "STALE" | "WRONG-PATH" => matches!(outcome, Err(SysError::TimedOut)),
        "EMPTY" => matches!(
            outcome,
            Err(SysError::Failed("native: child utun sockets empty"))
        ),
        "G" => matches!(
            outcome,
            Err(SysError::Failed(
                "native: child fd inventory"
                    | "native: child socket observation"
                    | "native: child socket changed"
                    | "native: utun socket identity mismatch"
            ))
        ),
        _ => matches!(
            outcome,
            Err(SysError::Failed("native: utun socket identity mismatch"))
        ),
    };
    let expected_reason = if id == "EMPTY" {
        "Failed(\"native: child utun sockets empty\")"
    } else {
        "Failed(\"native: utun socket identity mismatch\")"
    };
    let identity_ok = if identity_expected {
        successes == attempts
    } else if id == "G" {
        successes == 0 && socket_refusals == attempts && race_refusals > 0
    } else {
        successes == 0 && reasons.get(expected_reason) == Some(&attempts)
    };
    let ok = positive && spawn_refused && identity_ok;
    // A cleanup error replaces this row before any case JSON is published.
    rows.emit(out,id,ok,json!({"alive":alive,"fixture_observed":positive,"socket_inode":inode,"utun_sockets":observed.len(),"shared_utun":shared,"foreign_utun":foreign,"wrong_listener":wrong_listener,"spawn_refused":spawn_refused,"spawn_error":spawn_error,"identity_attempts":attempts,"socket_refusals":socket_refusals,"race_refusals":race_refusals,"refusal_reasons":reasons,"identity_successes":successes,"identity_expected":identity_expected}),
        &format!("fixture_observed={positive} spawn_refused={spawn_refused} attempts={attempts} race_refusals={race_refusals} socket_refusals={socket_refusals} identity_successes={successes}"))?;
    terminate(p, &c)?;
    p.release_utun(deadline(2))?;
    if inode {
        fs::remove_file(socket_path)?;
    }
    if wrong_listener {
        fs::remove_file(wrong_path)?;
    }
    Ok(())
}

fn descendants(all: &[scupper_darwin::KProc], helper: u32) -> Vec<i32> {
    let mut parents = vec![i32::try_from(helper).unwrap_or(-1)];
    loop {
        let new: Vec<_> = all
            .iter()
            .filter(|r| parents.contains(&r.ppid) && !parents.contains(&r.pid))
            .map(|r| r.pid)
            .collect();
        if new.is_empty() {
            break;
        }
        parents.extend(new);
    }
    parents.remove(0);
    parents.sort_unstable();
    parents
}

fn pfctl_census(out: &Path, p: &mut NativePlatform) -> Result<(u32, Vec<i32>, bool, i32)> {
    let held = p.qualification_utun().ok_or("utun handle absent")?;
    let sentinel = scupper_darwin::qual_inheritable_fd(held.as_fd(), 60)
        .map_err(|e| format!("pfctl sentinel fd: {e}"))?;
    let mut census = None;
    let mut observe = |tool: &scupper_darwin::Spawned| {
        census = Some((|| -> Result<_> {
            journal_child(out, tool.pid()).map_err(|e| format!("pfctl child journal: {e}"))?;
            let fds = scupper_darwin::proc_fds(tool.pid())
                .map_err(|e| format!("pfctl pid={} proc_fds: {e}", tool.pid()))?;
            let mut inherited = false;
            for fd in tool
                .socket_fds()
                .map_err(|e| format!("pfctl pid={} socket_fds: {e}", tool.pid()))?
            {
                inherited |= tool
                    .socket_so(fd)
                    .map_err(|e| format!("pfctl pid={} socket_so fd={fd}: {e}", tool.pid()))?
                    .is_utun();
            }
            Ok((tool.pid(), fds, inherited, sentinel.as_raw_fd()))
        })());
    };
    // The production runner owns the child and holds stdin open while observing
    // its actual pipes and fd actions. -n parses without changing packet filters.
    journal_child(out, std::process::id())?;
    let result = p
        .run_tool(
            crate::platform::Tool::Pfctl,
            Path::new("/sbin/pfctl"),
            &["pfctl", "-n", "-f", "-"],
            b"",
            8192,
            deadline(4),
            Some(&mut observe),
        )
        .map_err(|e| format!("pfctl run_tool: {e}"))?;
    let observed = census.ok_or("pfctl tool observer did not run")??;
    ensure(
        result.reap.settled() && !result.timed_out && !result.io_failed,
        &format!(
            "pfctl census incomplete: reap={:?} timed_out={} io_failed={}",
            result.reap, result.timed_out, result.io_failed
        ),
    )?;
    Ok(observed)
}

pub(super) fn artifact_crash_worker(out: &Path) -> Result<()> {
    artifacts::crash_worker(out)
}
