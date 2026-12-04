//! Own-path socket lifetime cases in the existing child worker.
use super::super::{
    Result, fs, json,
    tool::{
        deadline, ensure, fixture, journal_child, journal_platform, journal_wireguard_path, pin,
    },
    uapi,
};
use super::{Rows, attributes, terminate};
use crate::qual::child_artifact_oracle::measured;
use crate::{
    native::{NativePlatform, Paths},
    platform::{
        Child, ConfigKey, Enumeration, Platform, Setting, SysError, WriteOutcome,
        artifacts::{Artifact, contract, swap_refused},
    },
    snapshot::{self, Copy, Snapshot},
};
use scupper_core::mac::TunnelGeneration;
use serde_json::Value;
use std::{
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const IDS: &[&str] = &[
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
    "BUSY",
    "ALL",
];
fn socket(name: &str) -> PathBuf {
    Path::new("/var/run/wireguard").join(format!("{name}.sock"))
}
fn extra(name: &str) -> PathBuf {
    Path::new("/var/run/wireguard").join(format!("scupper-qual-{name}"))
}
fn empty(p: &mut NativePlatform) -> bool {
    p.managed_artifacts(deadline(2)) == Enumeration::Complete(vec![])
}
fn incomplete_inventory(p: &mut NativePlatform) -> (bool, String) {
    match p.managed_artifacts(deadline(2)) {
        Enumeration::Incomplete(error) => (true, format!("{error:?}")),
        Enumeration::Complete(_) => (false, "complete".into()),
    }
}
fn same(path: &Path, before: &fs::Metadata) -> bool {
    fs::symlink_metadata(path).is_ok_and(|after| {
        after.dev() == before.dev()
            && after.ino() == before.ino()
            && after.mode() == before.mode()
            && after.nlink() == before.nlink()
    })
}
struct Session {
    p: Option<NativePlatform>,
    root: PathBuf,
    paths: Vec<PathBuf>,
    state: Snapshot,
    sequence: u64,
}
impl Session {
    fn p(&mut self) -> &mut NativePlatform {
        self.p.as_mut().unwrap_or_else(|| std::process::abort())
    }
    fn new(out: &Path, id: &str) -> Result<Self> {
        let root = fixture(out).join(format!("cleanup-{id}"));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let mut p = new_platform(out, &root)?;
        let state = Snapshot::initial(None, p.boot_id());
        let mut s = Self {
            p: Some(p),
            root,
            paths: vec![],
            state,
            sequence: 1,
        };
        s.persist(true)?;
        ensure(
            empty(s.p()),
            "fresh socket inventory not complete and empty",
        )?;
        Ok(s)
    }
    fn persist(&mut self, create: bool) -> Result<()> {
        let bytes = snapshot::encode(self.sequence, &self.state)?;
        for copy in [Copy::A, Copy::B] {
            let result = if create {
                self.p().create_copy(copy, &bytes, deadline(2))
            } else {
                self.p().write_copy(copy, &bytes, deadline(2))
            };
            let result = if result == WriteOutcome::Busy {
                self.p().wait_write(deadline(2))
            } else {
                result
            };
            ensure(
                result == WriteOutcome::Synced,
                "cleanup fixture snapshot not synced",
            )?;
        }
        self.sequence += 1;
        Ok(())
    }
    fn spawn(&mut self, out: &Path, generation: u64) -> Result<Child> {
        // Same reservation as the engine, before a child can exist.
        self.state.machine.previous_generation = Some(generation);
        self.persist(false)?;
        journal_child(out, std::process::id())?;
        let result = self.p().spawn(
            TunnelGeneration::new(generation)?,
            attributes(),
            deadline(10),
        );
        if let Some(c) = self.p().spawned_children().last().cloned() {
            journal_child(out, c.pid)?;
            self.paths.push(socket(&c.utun));
        }
        Ok(result?)
    }
    fn register(&mut self, out: &Path, path: &Path) -> Result<()> {
        journal_wireguard_path(out, path)?;
        self.paths.push(path.to_owned());
        Ok(())
    }
    fn with_hook(
        &mut self,
        hook: impl FnOnce(&str) -> std::result::Result<(), SysError> + Send + 'static,
    ) {
        self.p = self.p.take().map(|p| p.with_artifact_unlink_hook(hook));
    }
}
fn new_platform(out: &Path, root: &Path) -> Result<NativePlatform> {
    let wg = std::env::current_exe()?.with_file_name("wireguard-go");
    Ok(journal_platform(
        out,
        NativePlatform::new(Paths::qualification(root.to_owned()))?
            .with_pins(vec![pin(&wg)?, pin(Path::new("/sbin/pfctl"))?], wg),
    ))
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(p) = self.p.as_mut() {
            for c in p.spawned_children().to_vec() {
                let _ = terminate(p, &c);
            }
            let _ = p.release_utun(deadline(2));
        }
        for path in self.paths.iter().rev() {
            if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                let _ = fs::remove_dir(path);
            } else {
                let _ = fs::remove_file(path);
            }
        }
    }
}
fn stale_after_kill(out: &Path, id: &str) -> Result<(Session, Child)> {
    let mut s = Session::new(out, id)?;
    let c = s.spawn(out, 1)?;
    terminate(s.p(), &c)?;
    ensure(
        fs::symlink_metadata(socket(&c.utun))?
            .file_type()
            .is_socket(),
        "real child did not leave socket after SIGKILL",
    )?;
    Ok((s, c))
}
fn stale(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "I")?;
    s.p().release_utun(deadline(2))?;
    wait_interface_absent(&c.utun)?;
    let refused = UnixStream::connect(socket(&c.utun))
        .err()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
    let listed =
        s.p().managed_artifacts(deadline(2)) == Enumeration::Complete(vec![c.utun.clone()]);
    let cleaned = s.p().cleanup_artifacts(deadline(2)).is_ok();
    let reread_empty = empty(s.p());

    contract(s.p(), deadline(2), &Artifact::Absent)?;
    Ok(
        json!({"real_child":true,"econnrefused":refused,"listed":listed,"cleaned":cleaned,"path_absent":fs::symlink_metadata(socket(&c.utun)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"empty":reread_empty}),
    )
}
fn foreign(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "J")?;
    s.p().release_utun(deadline(2))?;
    wait_interface_absent(&c.utun)?;
    let path = socket(&c.utun);
    let temporary = extra("j-temporary");
    // foreign() writes its path intent before the stub is created.
    s.paths.push(temporary.clone());
    let _foreign = uapi::foreign(out, "CLEANUP-J", &temporary)?;
    let metadata = fs::symlink_metadata(&temporary)?;
    fs::rename(&temporary, &path)?;
    let (incomplete, reason) = incomplete_inventory(s.p());
    let refused = s.p().cleanup_artifacts(deadline(2)).is_err();
    let retained = same(&path, &metadata);
    let contract_ok = contract(s.p(), deadline(2), &Artifact::ForeignLive).is_ok();
    let counts = uapi::counts(out, "CLEANUP-J", |v| {
        v["closed"].as_u64().is_some_and(|n| n >= 2)
    })?;
    Ok(
        json!({"incomplete":incomplete,"reason":reason,"cleanup_refused":refused,"retained":retained,"contract_ok":contract_ok,"bytes":counts["bytes"],"closed":counts["closed"]}),
    )
}
fn unrelated(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "K")?;
    let stale = socket("utun4294967291");
    let file = extra("k-file");
    let link = extra("k-link");
    let directory = extra("k-directory");
    for path in [&stale, &file, &link, &directory] {
        s.register(out, path)?;
    }
    drop(UnixListener::bind(&stale)?);
    fs::write(&file, b"unrelated bytes\0\xff")?;
    std::os::unix::fs::symlink(socket(&c.utun), &link)?;
    fs::create_dir(&directory)?;
    let paths = [&stale, &file, &link, &directory];
    let before = paths
        .iter()
        .map(fs::symlink_metadata)
        .collect::<std::io::Result<Vec<_>>>()?;
    let listed_only_ours =
        s.p().managed_artifacts(deadline(2)) == Enumeration::Complete(vec![c.utun.clone()]);
    let contract_ok = contract(s.p(), deadline(2), &Artifact::Stale).is_ok();
    let untouched = paths.iter().zip(&before).all(|(path, m)| same(path, m))
        && fs::read(&file)? == b"unrelated bytes\0\xff"
        && fs::read_link(&link)? == socket(&c.utun)
        && fs::read_dir(&directory)?.next().is_none();
    Ok(
        json!({"contract_ok":contract_ok,"listed_only_ours":listed_only_ours,"untouched":untouched,"empty":empty(s.p()),"unrelated_count":4}),
    )
}
fn wrong_types(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "L")?;
    let path = socket(&c.utun);
    fs::remove_file(&path)?;
    let target = extra("l-target");
    s.register(out, &target)?;
    fs::write(&target, b"symlink target stays unchanged")?;
    let target_meta = fs::symlink_metadata(&target)?;
    let stale_target = extra("l-stale-target");
    s.register(out, &stale_target)?;
    drop(UnixListener::bind(&stale_target)?);
    let stale_meta = fs::symlink_metadata(&stale_target)?;
    let mut refused = 0;
    let mut retained = 0;
    let mut reasons = Vec::new();
    let mut socket_symlink_listed = false;
    for kind in ["symlink", "file", "directory", "socket-symlink"] {
        match kind {
            "symlink" => std::os::unix::fs::symlink(&target, &path)?,
            "socket-symlink" => std::os::unix::fs::symlink(&stale_target, &path)?,
            "file" => fs::write(&path, b"own-path regular file")?,
            _ => fs::create_dir(&path)?,
        }
        let metadata = fs::symlink_metadata(&path)?;
        if kind == "socket-symlink" {
            socket_symlink_listed =
                s.p().managed_artifacts(deadline(2)) == Enumeration::Complete(vec![c.utun.clone()]);
        }
        let (incomplete, reason) = incomplete_inventory(s.p());
        reasons.push(reason);
        refused += u32::from(incomplete && s.p().cleanup_artifacts(deadline(2)).is_err());
        retained += u32::from(same(&path, &metadata));
        if kind == "directory" {
            fs::remove_dir(&path)?;
        } else if fs::symlink_metadata(&path).is_ok() {
            fs::remove_file(&path)?;
        }
    }
    Ok(
        json!({"refused":refused,"retained":retained,"reasons":reasons,"socket_symlink_listed":socket_symlink_listed,"stale_target_untouched":same(&stale_target,&stale_meta),"target_untouched":same(&target,&target_meta) && fs::read(&target)? == b"symlink target stays unchanged"}),
    )
}
fn swap(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "M")?;
    let path = socket(&c.utun);
    let temporary = extra("m-replacement");
    s.register(out, &temporary)?;
    drop(UnixListener::bind(&temporary)?);
    let replacement = fs::symlink_metadata(&temporary)?;
    let different = fs::symlink_metadata(&path)?.ino() != replacement.ino();
    s.with_hook(move |name| {
        fs::rename(&temporary, socket(name))
            .map_err(|_| SysError::Failed("qualification swap failed"))
    });
    let result = s.p().cleanup_artifacts(deadline(2));
    let refused = swap_refused(&result, &s.p().managed_artifacts(deadline(2)));
    Ok(
        json!({"different_inode":different,"refused":refused,"replacement_untouched":same(&path,&replacement),"reason":format!("{result:?}")}),
    )
}
fn adapter_cleanup_order(out: &Path) -> Result<Value> {
    let mut s = Session::new(out, "N")?;
    let c = s.spawn(out, 1)?;
    let trace_start = s.p().call_trace().len();
    terminate(s.p(), &c)?;
    let stopped = scupper_darwin::sysctl_kern_proc_pid(c.pid)?.is_none();
    let child_path = s.p().child_path().to_owned();
    let mut history = s.state.image_history.clone();
    history.record(c.image.ok_or("cleanup child image missing")?.uuid);
    let pins: Vec<_> = crate::engine::PINNED_TOOLS.iter().map(Path::new).collect();
    let swept = crate::platform::sweep_with_history(
        s.p(),
        &child_path,
        &[],
        &history,
        &pins,
        &crate::platform::Timings::default(),
        deadline(5),
    ) == crate::platform::Sweep::Swept;
    s.p().cleanup_artifacts(deadline(2))?;
    s.p().remove_anchor(deadline(5))?;
    let started = Instant::now();
    s.p().release_utun(deadline(2))?;
    while scupper_darwin::interface_index(&c.utun).is_ok()
        && started.elapsed() < Duration::from_secs(2)
    {
        thread::sleep(Duration::from_millis(5));
    }
    let linger_ms = started.elapsed().as_millis();
    let lingering = scupper_darwin::interface_index(&c.utun).is_ok();
    let reread = empty(s.p());
    let trace = s.p().call_trace();
    let ordered = [
        "kill_process",
        "reap_children",
        "processes",
        "processes",
        "cleanup_artifacts",
        "remove_anchor",
        "release_utun",
        "managed_artifacts",
    ]
    .iter()
    .try_fold(trace_start, |offset, step| {
        trace[offset..]
            .iter()
            .position(|s| s == step)
            .map(|i| offset + i + 1)
    })
    .is_some();
    Ok(
        json!({"stopped":stopped,"swept":swept,"ordered":ordered,"empty":reread,"linger_ms":linger_ms,"interface_lingers":lingering,"scope":"adapter cleanup in engine order"}),
    )
}
fn reuse(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "O")?;
    let path = socket(&c.utun);
    let prior = fs::symlink_metadata(&path)?;
    let unit = s
        .p()
        .qualification_utun()
        .ok_or("reuse utun absent")?
        .unit();
    s.p = s.p.take().map(|p| {
        p.with_uapi_material(
            crate::decode::uapi::UapiMaterial::new(
                zeroize::Zeroizing::new([1; 32]),
                [2; 32],
                "127.0.0.1:9"
                    .parse()
                    .unwrap_or_else(|_| std::process::abort()),
                vec![],
                0,
                0,
            )
            .unwrap_or_else(|_| std::process::abort()),
        )
    });
    // The held configure must fail; which check refuses first (no live child, or the
    // refused connect) is recorded, not required. The stale socket itself is proven
    // refusing by the direct connect below.
    let held_result = s
        .p()
        .configure(ConfigKey::Uapi, &Setting::Uapi(1), deadline(2));
    let held_refused = held_result.is_err();
    let held_reason = format!("{held_result:?}");
    s.p().release_utun(deadline(2))?;
    let trace_start = s.p().call_trace().len();
    // Direct transport observation after release; configure can fail before connect.
    let stale_refused = held_refused
        && scupper_darwin::uapi_connect(&path, Duration::from_secs(deadline(2).0))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
    let until = Instant::now() + Duration::from_secs(2);
    while scupper_darwin::interface_index(&c.utun).is_ok() && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
    s.p().qualification_next_utun_unit(unit);
    let next = s.spawn(out, 2)?;
    let reused = next.utun == c.utun;
    let cleanup_removed = s.p().call_trace()[trace_start..]
        .iter()
        .any(|call| call == "cleanup_artifacts");
    let replacement = fs::symlink_metadata(&path).ok();
    let new_path_exists = replacement
        .as_ref()
        .is_some_and(|m| m.file_type().is_socket());
    let startup_removed = new_path_exists
        && replacement
            .as_ref()
            .is_some_and(|m| m.dev() != prior.dev() || m.ino() != prior.ino());
    let authenticated_new = s.p().read_config(ConfigKey::Uapi, deadline(2)).is_ok();
    Ok(
        json!({"reused":reused,"stale_refused":stale_refused,"held_reason":held_reason,"startup_removed":startup_removed,"cleanup_removed":cleanup_removed,"new_path_exists":new_path_exists,"authenticated_new":authenticated_new,"new_generation":next.generation}),
    )
}
fn restart(out: &Path) -> Result<Value> {
    let mut s = Session::new(out, "P")?;
    // Interrupt the helper-side flow after the real child has opened its socket.
    // The adapter is then dropped, exactly as on restart. The delayed-write
    // mutation cannot reach its journal write across this interruption.
    s.p = s.p.take().map(|p| {
        p.with_artifact_spawn_hook(|| {
            Err(SysError::Failed("qualification: spawn flow interrupted"))
        })
    });
    let interrupted = s.spawn(out, 1).is_err_and(|e| {
        e.to_string()
            .contains("qualification: spawn flow interrupted")
    });
    let c = s
        .p()
        .spawned_children()
        .last()
        .cloned()
        .ok_or("restart child missing")?;
    terminate(s.p(), &c)?;
    let path = socket(&c.utun);
    let stale_socket = fs::symlink_metadata(&path)?.file_type().is_socket()
        && UnixStream::connect(&path)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
    s.p().release_utun(deadline(2))?;
    wait_interface_absent(&c.utun)?;
    drop(s.p.take());
    s.p = Some(new_platform(out, &s.root)?);
    let journal = s.root.join("utun-names");
    let journal_known =
        fs::read_to_string(&journal).is_ok_and(|text| text.lines().any(|line| line == c.utun));
    let listed =
        s.p().managed_artifacts(deadline(2)) == Enumeration::Complete(vec![c.utun.clone()]);
    let cleaned = s.p().cleanup_artifacts(deadline(2)).is_ok();
    let reread = empty(s.p());
    let journal_dropped =
        fs::read_to_string(journal).is_ok_and(|text| text == "scupper-utun-names 1\n");
    Ok(
        json!({"flow_interrupted":interrupted,"stale_socket":stale_socket,"journal_known":journal_known,"listed":listed,"cleaned":cleaned,"empty":reread,"journal_dropped":journal_dropped,"path_absent":!path.exists()}),
    )
}
fn corrupt_restart(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "P-CORRUPT")?;
    let path = socket(&c.utun);
    let before = fs::symlink_metadata(&path)?;
    s.p().release_utun(deadline(2))?;
    drop(s.p.take());
    fs::write(
        s.root.join("utun-names"),
        b"scupper-utun-names 9\ninvalid\n",
    )?;
    s.p = Some(new_platform(out, &s.root)?);
    let (incomplete, reason) = incomplete_inventory(s.p());
    let refused = s.p().cleanup_artifacts(deadline(2)).is_err();
    Ok(
        json!({"incomplete":incomplete,"reason":reason,"cleanup_refused":refused,"retained":same(&path,&before),"complete_empty":empty(s.p())}),
    )
}
fn owned(out: &Path) -> Result<Value> {
    let mut s = Session::new(out, "OWNED-LIVE")?;
    let c = s.spawn(out, 1)?;
    let path = socket(&c.utun);
    let before = fs::symlink_metadata(&path)?;
    let (incomplete, reason) = incomplete_inventory(s.p());
    let refused = s.p().cleanup_artifacts(deadline(2)).is_err();
    Ok(
        json!({"incomplete":incomplete,"reason":reason,"cleanup_refused":refused,"retained":same(&path,&before)}),
    )
}
fn error(out: &Path) -> Result<Value> {
    let (mut s, c) = stale_after_kill(out, "ERROR")?;
    // A multiply linked socket is a deterministic metadata refusal on macOS.
    let path = socket(&c.utun);
    let extra = extra("error-link");
    s.register(out, &extra)?;
    fs::hard_link(&path, &extra)?;
    let before = fs::symlink_metadata(&path)?;
    let (incomplete, reason) = incomplete_inventory(s.p());
    let refused = s.p().cleanup_artifacts(deadline(2)).is_err();
    let retained = same(&path, &before);
    fs::remove_file(&extra)?;
    s.p = s.p.take().map(NativePlatform::with_artifact_metadata_error);
    let (read_incomplete, read_reason) = incomplete_inventory(s.p());
    let read_cleanup_refused = s.p().cleanup_artifacts(deadline(2)).is_err();
    Ok(
        json!({"incomplete":incomplete,"reason":reason,"cleanup_refused":refused,"retained":retained,"nlink":before.nlink(),"read_incomplete":read_incomplete,"read_reason":read_reason,"read_cleanup_refused":read_cleanup_refused,"read_retained":fs::symlink_metadata(&path).is_ok()}),
    )
}
fn record_name(s: &mut Session, out: &Path, name: &str) -> Result<()> {
    crate::utun_journal::Journal::new(&s.root).add(name)?;
    drop(s.p.take());
    s.p = Some(new_platform(out, &s.root)?);
    Ok(())
}
fn wait_interface_absent(name: &str) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(2);
    while scupper_darwin::interface_index(name).is_ok() && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
    ensure(
        scupper_darwin::interface_index(name).is_err(),
        "foreign fixture interface remains",
    )
}
fn pruned(s: &Session, name: &str) -> bool {
    fs::read_to_string(s.root.join("utun-names"))
        .is_ok_and(|text| !text.lines().any(|line| line == name))
}
fn busy(out: &Path) -> Result<Value> {
    let mut s = Session::new(out, "BUSY")?;
    let foreign_utun = scupper_darwin::utun_create()?;
    let name = foreign_utun.name().to_owned();
    let unit = foreign_utun.unit();
    drop(foreign_utun);
    wait_interface_absent(&name)?;
    let path = socket(&name);
    s.register(out, &path)?;
    record_name(&mut s, out, &name)?;
    let stub = uapi::foreign_mode(out, "BUSY-NO-IF", &path, "--bound")?;
    let no_interface = scupper_darwin::interface_index(&name).is_err();
    let refused = UnixStream::connect(&path)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
    let listed = s.p().managed_artifacts(deadline(2)) == Enumeration::Complete(vec![name.clone()]);
    let removed = s.p().cleanup_artifacts(deadline(2)).is_ok() && !path.exists() && listed;
    drop(stub);
    let foreign_utun = scupper_darwin::qual_utun_unit(unit)?;
    ensure(
        foreign_utun.name() == name,
        "foreign interface name mismatch",
    )?;
    let mut raw = json!({"unheld":s.p().qualification_utun().is_none(),"no_interface":no_interface,"refused":refused,"removed":removed});
    for (mode, prefix) in [("--bound", "bound"), ("--backlog", "backlog")] {
        record_name(&mut s, out, &name)?;
        let id = format!("BUSY-{prefix}");
        let stub = uapi::foreign_mode(out, &id, &path, mode)?;
        let before = fs::symlink_metadata(&path)?;
        raw[format!("{prefix}_unlisted")] = json!(empty(s.p()));
        raw[format!("{prefix}_pruned")] = json!(pruned(&s, &name));
        let cleaned = s.p().cleanup_artifacts(deadline(2)).is_ok();
        raw[format!("{prefix}_retained")] = json!(cleaned && same(&path, &before));
        raw[format!("{prefix}_unprobed")] = json!(
            !s.p()
                .call_trace()
                .iter()
                .any(|line| line == &format!("artifact:{name}:metadata")
                    || line == &format!("artifact:{name}:probe"))
        );
        if prefix == "backlog" {
            let counts: Value =
                serde_json::from_slice(&fs::read(out.join(format!("uapi-{id}-counts.json")))?)?;
            raw["backlog_full"] = json!(counts["queue_full"] == 1);
            raw["backlog_queued"] = counts["connections"].clone();
            raw["backlog_errno"] = counts["backlog_errno"].clone();
        }
        drop(stub);
        if path.exists() {
            fs::remove_file(&path)?;
        }
    }
    drop(foreign_utun);
    wait_interface_absent(&name)?;
    // Interface appears after stale classification, before unlink.
    record_name(&mut s, out, &name)?;
    drop(UnixListener::bind(&path)?);
    let before = fs::symlink_metadata(&path)?;
    let holder = std::sync::Arc::new(std::sync::Mutex::new(None));
    let captured = holder.clone();
    s.with_hook(move |_| {
        *captured.lock().map_err(|_| SysError::Unknown)? =
            Some(scupper_darwin::qual_utun_unit(unit).map_err(|_| SysError::Unknown)?);
        Ok(())
    });
    let cleaned = s.p().cleanup_artifacts(deadline(2)).is_ok();
    raw["race_retained"] = json!(cleaned && same(&path, &before));
    raw["race_pruned"] = json!(pruned(&s, &name));
    Ok(raw)
}
fn all_names(out: &Path) -> Result<Value> {
    let mut s = Session::new(out, "ALL")?;
    // Sorting puts both blocked names before the stale name.
    let names = ["utun4294967280", "utun4294967281", "utun4294967282"];
    for name in names {
        ensure(
            scupper_darwin::interface_index(name).is_err(),
            "all-names fixture interface exists",
        )?;
        let path = socket(name);
        s.register(out, &path)?;
        crate::utun_journal::Journal::new(&s.root).add(name)?;
    }
    fs::write(socket(names[0]), b"blocked file")?;
    fs::create_dir(socket(names[1]))?;
    drop(UnixListener::bind(socket(names[2]))?);
    let blocked = fs::symlink_metadata(socket(names[0]))?;
    drop(s.p.take());
    s.p = Some(new_platform(out, &s.root)?);
    let (inventory_incomplete, reason) = incomplete_inventory(s.p());
    let result = s.p().cleanup_artifacts(deadline(2));
    let trace = s.p().call_trace();
    let all_traced = ["managed_artifacts", "cleanup_artifacts"]
        .iter()
        .all(|method| {
            [(names[0], "regular file"), (names[1], "directory")]
                .iter()
                .all(|(name, class)| {
                    trace.iter().any(|line| {
                        line.contains(&format!("{method}:{name}:")) && line.contains(class)
                    })
                })
        });
    Ok(
        json!({"inventory_incomplete":inventory_incomplete,"cleanup_refused":result.is_err(),
        "stale_removed":!socket(names[2]).exists(),"blocked_retained":same(&socket(names[0]),&blocked) && socket(names[1]).is_dir(),
        "all_traced":all_traced,"first_reason":reason == "Failed(\"artifact: regular file\")" && result == Err(SysError::Failed("artifact: regular file"))}),
    )
}
pub(super) fn worker(out: &Path, rows: &mut Rows) -> Result<bool> {
    let mut failed = false;
    for id in IDS {
        let result = match *id {
            "I" => stale(out),
            "J" => foreign(out),
            "K" => unrelated(out),
            "L" => wrong_types(out),
            "M" => swap(out),
            "N" => adapter_cleanup_order(out),
            "O" => reuse(out),
            "P" => restart(out),
            "P-CORRUPT" => corrupt_restart(out),
            "OWNED-LIVE" => owned(out),
            "BUSY" => busy(out),
            "ALL" => all_names(out),
            _ => error(out),
        };
        match result {
            Ok(raw) => {
                let ok = measured(id, &raw);
                failed |= !ok;
                rows.emit(
                    out,
                    id,
                    ok,
                    raw.clone(),
                    &format!(
                        "{} observations={raw}",
                        if *id == "N" {
                            "adapter cleanup in engine order"
                        } else {
                            "own-path"
                        }
                    ),
                )?;
            }
            Err(error) => {
                failed = true;
                rows.record(
                    out,
                    id,
                    "fail",
                    json!({"error":error.to_string()}),
                    &format!("own-path measurement error={error}"),
                )?;
            }
        }
    }
    Ok(failed)
}

pub(super) fn crash_worker(out: &Path) -> Result<()> {
    let paths = [
        extra("restore-file"),
        extra("restore-socket"),
        extra("restore-link"),
        extra("restore-directory"),
        extra("restore-temporary"),
        extra("restore-foreign"),
    ];
    for path in &paths {
        journal_wireguard_path(out, path)?;
    }
    fs::write(&paths[0], b"fixture left by worker death")?;
    let _listener = UnixListener::bind(&paths[1])?;
    let target = fixture(out).join("restore-symlink-target");
    fs::write(&target, b"restore must not follow this link")?;
    std::os::unix::fs::symlink(&target, &paths[2])?;
    fs::create_dir(&paths[3])?;
    drop(UnixListener::bind(&paths[4])?);
    // foreign() appends the same write-ahead intent before starting its stub.
    let _foreign = uapi::foreign(out, "CLEANUP-RESTORE", &paths[5])?;
    super::super::write_json(
        out,
        "tool-worker-artifact-crash.json",
        &json!({"pid":std::process::id(),"ready":true,"paths":paths,"target":target}),
    )?;
    // The controller kills this job. No destructor may clean these fixtures.
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}
fn restore_guards(out: &Path) -> Result<bool> {
    let mut s = Session::new(out, "RESTORE-GUARDS")?;
    let interface = scupper_darwin::utun_create()?;
    let name = interface.name().to_owned();
    let path = socket(&name);
    s.register(out, &path)?;
    let entry = serde_json::from_value(json!({"kind":"r4-wireguard-path","path":path}))?;
    let entries = [entry];
    let mut actions = vec![];
    let mut failures = vec![];
    let bound = uapi::foreign_mode(out, "RESTORE-BOUND", &path, "--bound")?;
    let before = fs::symlink_metadata(&path)?;
    super::super::tool::restore_wireguard_paths(&entries, &mut actions, &mut failures);
    let interface_retained = same(&path, &before) && actions.is_empty() && failures.len() == 1;
    drop(bound);
    drop(interface);
    wait_interface_absent(&name)?;
    fs::remove_file(&path)?;
    let live = uapi::foreign(out, "RESTORE-LIVE", &path)?;
    let before = fs::symlink_metadata(&path)?;
    failures.clear();
    super::super::tool::restore_wireguard_paths(&entries, &mut actions, &mut failures);
    let live_retained = same(&path, &before) && actions.is_empty() && failures.len() == 1;
    drop(live);
    fs::remove_file(&path)?;
    fs::write(&path, b"restore must retain wrong type")?;
    let before = fs::symlink_metadata(&path)?;
    failures.clear();
    super::super::tool::restore_wireguard_paths(&entries, &mut actions, &mut failures);
    let file_retained = same(&path, &before) && actions.is_empty() && failures.len() == 1;
    fs::remove_file(&path)?;
    drop(UnixListener::bind(&path)?);
    failures.clear();
    super::super::tool::restore_wireguard_paths(&entries, &mut actions, &mut failures);
    Ok(interface_retained
        && live_retained
        && file_retained
        && !path.exists()
        && failures.is_empty()
        && actions.len() == 1)
}
pub(super) fn restore_case(out: &Path) -> Result<bool> {
    let (service, record) = super::super::tool::launch_job(out, "artifact-crash", false)?;
    let pid = u32::try_from(record["pid"].as_u64().ok_or("crash worker pid")?)?;
    let paths: Vec<PathBuf> = serde_json::from_value(record["paths"].clone())?;
    let before = paths.iter().all(|path| fs::symlink_metadata(path).is_ok());
    ensure(
        super::super::invoke("/bin/launchctl", &["kill", "SIGKILL", &service]).complete(),
        "crash worker SIGKILL failed",
    )?;
    ensure(
        super::super::invoke("/bin/launchctl", &["bootout", &service]).complete(),
        "crash worker bootout failed",
    )?;
    let until = Instant::now() + Duration::from_secs(3);
    let group_absent = loop {
        let absent = scupper_darwin::sysctl_kern_proc_all()?
            .iter()
            .all(|p| u32::try_from(p.pgid).ok() != Some(pid));
        if absent || Instant::now() >= until {
            break absent;
        }
        thread::sleep(Duration::from_millis(5));
    };
    ensure(group_absent, "crash worker group still running")?;
    let left_after_death = paths.iter().all(|path| fs::symlink_metadata(path).is_ok());
    let entries = super::super::resources::entries(out)?;
    let mut actions = vec![];
    let mut failures = vec![];
    super::super::tool::restore_wireguard_paths(&entries, &mut actions, &mut failures);
    let absent = paths
        .iter()
        .all(|p| fs::symlink_metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound));
    let actions_before = actions.len();
    super::super::tool::restore_wireguard_paths(&entries, &mut actions, &mut failures);
    let idempotent = actions_before == actions.len() && failures.is_empty();
    let target: PathBuf = serde_json::from_value(record["target"].clone())?;
    let target_untouched = fs::read(target)? == b"restore must not follow this link";
    let guards = restore_guards(out)?;
    let ok = before
        && left_after_death
        && group_absent
        && absent
        && idempotent
        && target_untouched
        && guards;
    let mut rows = Rows {
        values: super::super::read_json(&out.join("child-rows.json"))?,
        results: vec![],
    };
    rows.emit(out,"RESTORE",ok,json!({"guards":guards,"fixture_count":paths.len(),"before":before,"left_after_death":left_after_death,"group_absent":group_absent,"absent":absent,"idempotent":idempotent,"target_untouched":target_untouched,"failures":failures}),&format!("worker_death={group_absent} fixtures={} absent={absent} idempotent={idempotent}",paths.len()))?;
    for result in &rows.results {
        super::super::save_case(out, result)?;
    }
    Ok(ok)
}
