//! Launchd contract and raw measurement campaign. The qualification anchor is
//! unhooked; its contents supply no blocking, reachability or ordering evidence.
use super::{
    CaseResult, Evidence, Result, Verdict, environment_issue, executable_sha256, invoke_before,
    json, protected_path, require_ack, save_case, write_json,
};
use crate::{
    decode::{
        pfanchor, pftext,
        pftoken::{Assumption, Assumptions},
    },
    engine::Engine,
    native::{NativePlatform, Paths, TrustedExecutable},
    platform::{
        Child, Deadline, Enumeration, ExeId, Fence, Platform, ProcInfo, SpawnAttributes, SysError,
        WriteOutcome,
        tests::{
            Capability, ContractHarness, ExeIdentity, Readback, SelectiveInterfaceStates,
            pretunnel_fixture, run_anchor_contracts, run_core_contracts,
        },
    },
    snapshot::{self, Copy, CopyClass, Snapshot},
};
use scupper_core::mac::{TunnelGeneration, policy, verify};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const ANCHOR: &str = "scupper-qual/scupper";
const HOOKED: &str = "com.apple/scupper";
const SENTINEL: &str = "com.apple/scupper-qual";
fn ensure(ok: bool, reason: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(reason.to_owned().into())
    }
}
fn env(ok: bool, reason: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(environment_issue(reason))
    }
}
fn deadline() -> Deadline {
    let seconds = CASE_END.with(|limit| {
        limit.get().map_or(5, |limit| {
            limit
                .saturating_duration_since(Instant::now())
                .as_secs()
                .min(5)
        })
    });
    Deadline(scupper_darwin::monotonic_raw().as_secs() + seconds)
}
thread_local! { static CASE_END: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) }; }
fn end() -> Instant {
    let end = Instant::now() + Duration::from_secs(8);
    CASE_END.with(|limit| limit.get().map_or(end, |limit| limit.min(end)))
}
fn budget() -> Result<()> {
    env(
        CASE_END.with(|limit| {
            limit
                .get()
                .is_none_or(|limit| Instant::now() + Duration::from_secs(1) < limit)
        }),
        "qualification case deadline/budget exhausted",
    )
}
fn within_budget<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    budget()?;
    let result = operation();
    budget()?;
    result
}
fn append(out: &Path, value: &Value) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(out.join("resources.jsonl"))?;
    writeln!(file, "{value}")?;
    file.sync_all()?;
    Ok(())
}
fn pin(path: &Path) -> Result<TrustedExecutable> {
    protected_path(path, false)?;
    let meta = fs::symlink_metadata(path)?;
    Ok(TrustedExecutable {
        path: path.into(),
        exe: ExeId {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        sha256: Sha256::digest(fs::read(path)?).into(),
    })
}
fn platform(out: &Path, root: &Path, child: &Path) -> Result<NativePlatform> {
    let mut pins = crate::engine::PINNED_TOOLS
        .iter()
        .map(|p| pin(Path::new(p)))
        .collect::<Result<Vec<_>>>()?;
    pins.push(pin(child)?);
    let mut p =
        NativePlatform::new(Paths::qualification(root.into()))?.with_pins(pins, child.into());
    p.capture_contract_pf_text(out.into());
    // PF reference campaign-only assumptions. This grants no anchor text/golden review status.
    p.reference_assumptions(Assumptions {
        pf_token_layout: Assumption::Established,
        eexist_establishes_anonymous: Assumption::Established,
        disable_voids_references: Assumption::Established,
        fingerprints: Assumption::Established,
    });
    Ok(p)
}
fn child_pin() -> Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("wireguard-go"))
}
fn raw(out: &Path, p: &mut NativePlatform, args: &[&str], input: &[u8]) -> Result<Evidence> {
    let result = within_budget(|| super::pf::raw_input(out, p, args, input, end()))?;
    if args == ["-s", "states", "-v"] {
        let vv =
            within_budget(|| super::pf::raw_input(out, p, &["-s", "states", "-vv"], &[], end()))?;
        write_json(
            out,
            &format!("{}.json", super::unique("state-formats")),
            &json!({"build":pftext::Build::system()?.as_str(),"v":result,"vv":vv,"vv_capture_only":true}),
        )?;
    }
    Ok(result)
}
fn reviewed_row(e: &Evidence, op: pfanchor::Operation) -> Result<pfanchor::Text> {
    env(
        !e.timed_out && !e.truncated,
        "incomplete pfctl control evidence",
    )?;
    pfanchor::proposed(
        &pftext::Build::system()?,
        op,
        crate::platform::ForeignClass::Translation,
        e.exit_code.ok_or("missing pfctl exit")?,
        e.stdout.as_bytes(),
        e.stderr.as_bytes(),
    )
    .map_err(|error| format!("pfctl control row mismatch: {op:?} {error:?}").into())
}
fn scoped(out: &Path, p: &mut NativePlatform, path: &str) -> Result<()> {
    within_budget(|| super::resources::recheck_foreign_tokens(out, end()))?;
    if super::resources::anchor_read(out, path, end()).is_ok_and(|text| text.is_none()) {
        return Ok(());
    }
    env(
        !super::super::contract_check::unmodifiable_anchor(path),
        &format!("unremovable _-anchor content: {path}"),
    )?;
    for (op, class) in [
        (pfanchor::Operation::Rules, "rules"),
        (pfanchor::Operation::Nat, "nat"),
        (pfanchor::Operation::Tables, "Tables"),
        (pfanchor::Operation::Dummynet, "dummynet"),
    ] {
        let e = raw(out, p, &["-a", path, "-F", class], &[])?;
        reviewed_row(&e, op)?;
    }
    Ok(())
}
fn case(out: &Path, id: &str, f: impl FnOnce(&mut CaseResult) -> Result<()>) -> Result<CaseResult> {
    let mut result = CaseResult {
        case: id.into(),
        binary_sha256: executable_sha256()?,
        verdict: Verdict::Inconclusive,
        iterations: 0,
        elapsed_ms: None,
        detail: "Reviewed per-build rows and optimizer-none goldens; case incomplete".into(),
        evidence: vec![],
    };
    let start = Instant::now();
    let case_seconds = match id {
        "Q-DESC-BOUNDS" => super::super::desc_controls::BOUNDS_CASE_SECONDS,
        "Q-DESC-COUNT" => super::super::desc_controls::COUNT_CASE_SECONDS,
        _ => 180,
    };
    if matches!(
        id,
        "Q-ANCHOR"
            | "Q-DESCENDANTS"
            | "Q-DESC-CLASSES"
            | "Q-DESC-BOUNDS"
            | "Q-DESC-COUNT"
            | "Q-DESC-HIDDEN-D1"
            | "Q-DESC-HIDDEN-D2"
    ) {
        CASE_END.with(|limit| limit.set(Some(start + Duration::from_secs(case_seconds))));
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut result))) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            result.verdict = if error.is::<super::EnvironmentIssue>() {
                Verdict::Inconclusive
            } else {
                Verdict::ContractViolation
            };
            result.detail = error.to_string();
        }
        Err(panic) => {
            result.verdict = Verdict::ContractViolation;
            result.detail = format!(
                "contract_violation: {}",
                panic.downcast_ref::<String>().map_or_else(
                    || panic
                        .downcast_ref::<&str>()
                        .copied()
                        .unwrap_or("contract panic"),
                    String::as_str
                )
            );
        }
    }
    if matches!(
        id,
        "Q-ANCHOR"
            | "Q-DESCENDANTS"
            | "Q-DESC-CLASSES"
            | "Q-DESC-BOUNDS"
            | "Q-DESC-COUNT"
            | "Q-DESC-HIDDEN-D1"
            | "Q-DESC-HIDDEN-D2"
    ) {
        CASE_END.with(|limit| limit.set(None));
        if start.elapsed() >= Duration::from_secs(case_seconds)
            && result.verdict != Verdict::ContractViolation
        {
            result.verdict = Verdict::Inconclusive;
            write!(
                &mut result.detail,
                "; {id} stopped at its {case_seconds}-second case budget"
            )?;
        }
    }
    result.elapsed_ms = Some(start.elapsed().as_millis());
    save_case(out, &result)?;
    Ok(result)
}
pub(super) fn run(out: &Path) -> Result<()> {
    require_ack(out)?;
    super::pf::baseline(out)?;
    append(out, &json!({"kind":"r6-pf"}))?;
    append(
        out,
        &json!({"kind":"r4-tree","path":out.join("r4-fixtures")}),
    )?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(out.join("r4-fixtures"))?;
    let (service, record) = super::tool::launch_job(out, "contracts", false)?;
    let stop = invoke_before("/bin/launchctl", &["bootout", &service], end());
    ensure(stop.complete(), "contracts launchd bootout failed")?;
    super::pf::stop_groups(out, end())?;
    ensure(
        record["finished"] == true && record["failed"] == false,
        "contracts cell failed; inspect case verdicts",
    )
}
pub(super) fn worker(out: &Path) -> Result<()> {
    super::pf::baseline(out)?;
    let own = scupper_darwin::sysctl_kern_proc_pid(std::process::id())?
        .ok_or("contracts worker absent")?;
    ensure(
        own.ppid == 1 && own.pid == own.pgid,
        "contracts require ppid 1 and group leader",
    )?;
    append(
        out,
        &json!({"kind":"r6-group","pid":own.pid,"start":format!("{}:{}",own.start.0,own.start.1)}),
    )?;
    write_json(
        out,
        "contracts-context.json",
        &json!({"pid":own.pid,"pgid":own.pgid,"ppid":own.ppid,"AbandonProcessGroup":false,"anchor":ANCHOR,"unhooked":true,"claim":"load/read/flush/inventory only"}),
    )?;
    let mut results = vec![];
    for (id, operation) in [
        (
            "Q-ANCHOR",
            anchors as fn(&Path, &mut CaseResult) -> Result<()>,
        ),
        ("Q-CONTRACTS", contracts),
        ("Q-E2E", e2e),
        ("Q-FLUSH", flush),
        ("Q-DESCENDANTS", descendants),
        ("Q-DESC-CLASSES", super::desc_controls::classes),
        ("Q-DESC-BOUNDS", super::desc_controls::bounds),
        ("Q-DESC-COUNT", super::desc_controls::count),
        ("Q-DESC-HIDDEN-D1", super::desc_controls::hidden_d1),
        ("Q-DESC-HIDDEN-D2", super::desc_controls::hidden_d2),
    ] {
        results.push(case(out, id, |r| operation(out, r))?);
        let mut p = platform(out, &out.join("r4-fixtures"), &child_pin()?)?;
        let entries = super::resources::entries(out)?;
        for path in [ANCHOR, HOOKED, SENTINEL] {
            if entries.iter().any(|e| e.kind == "anchor" && e.path == path) {
                // Cleanup authority comes only from the original absence check.
                // Preserve failed cleanup as evidence; independent restore retries.
                let cleanup = scoped(out, &mut p, path);
                let absence = super::resources::anchor_read(out, path, end());
                let record = json!({"case":id,"anchor":path,"cleanup":format!("{cleanup:?}"),"absence":super::super::contract_check::artifact_read_result(&absence)});
                write_json(
                    out,
                    &format!("{}.json", super::unique("contracts-between-cases")),
                    &record,
                )?;
                if path == ANCHOR && absence != Ok(None) {
                    write_json(out, "shared-anchor-cleanup-failure.json", &record)?;
                }
            }
        }
    }
    let failed = results
        .iter()
        .any(|r| r.verdict == Verdict::ContractViolation);
    write_json(out, "verdicts.json", &results)?;
    write_json(
        out,
        "tool-worker-contracts.json",
        &json!({"finished":true,"failed":failed}),
    )
}

struct Harness {
    p: NativePlatform,
    own: PathBuf,
    scratch: PathBuf,
    build: String,
}
impl ContractHarness<NativePlatform> for Harness {
    fn utun_handoff(&self) -> Capability {
        crate::platform::tests::NATIVE_UTUN_HANDOFF
    }
    fn platform(&mut self) -> &mut NativePlatform {
        &mut self.p
    }
    fn enumerated_exe_identity(&self) -> ExeIdentity {
        ExeIdentity::Unavailable
    }
    fn selective_interface_states(&self) -> SelectiveInterfaceStates {
        SelectiveInterfaceStates::Unsupported
    }
    fn readback(&self, intended: &policy::AnchorText, observed: &str) -> Readback {
        super::super::contract_check::readback(&self.build, intended, observed)
    }
    fn own_executable(&self) -> &Path {
        &self.own
    }
    fn scratch_executable(&self) -> &Path {
        &self.scratch
    }
    fn unlink_scratch_executable(&mut self) -> std::result::Result<(), SysError> {
        fs::remove_file(&self.scratch).map_err(|_| SysError::Failed("scratch unlink"))
    }
    fn scratch_child(&mut self) -> std::result::Result<Child, SysError> {
        self.p.spawn(
            TunnelGeneration::new(1).map_err(|_| SysError::Unknown)?,
            SpawnAttributes {
                default_signals: true,
                empty_signal_mask: true,
                cloexec_default: true,
                synchronous: true,
            },
            deadline(),
        )
    }
    fn scratch_process(&mut self) -> std::result::Result<ProcInfo, SysError> {
        let child = self.scratch_child()?;
        match self.p.processes(deadline()) {
            Enumeration::Complete(procs) => procs
                .into_iter()
                .find(|p| p.pid == child.pid)
                .ok_or(SysError::Unknown),
            Enumeration::Incomplete(e) => Err(e.error),
        }
    }
}
fn contracts(out: &Path, r: &mut CaseResult) -> Result<()> {
    within_budget(|| super::resources::recheck_foreign_tokens(out, end()))?;
    let root = out.join("r4-fixtures/contract-storage");
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let scratch = root.join("contract-executable");
    fs::copy(child_pin()?, &scratch)?;
    write_json(
        out,
        "contract-copy-identities.json",
        &json!({"source_name":"wireguard-go","source_sha256":format!("{:x}",Sha256::digest(fs::read(child_pin()?)?)),"copy_sha256":format!("{:x}",Sha256::digest(fs::read(&scratch)?))}),
    )?;
    super::tool::prepare_wireguard_directory(out)?;
    let p = platform(out, &root, &scratch)?;
    let mut h = Harness {
        p,
        own: std::env::current_exe()?,
        scratch,
        build: pftext::Build::system()?.as_str().into(),
    };
    let mut core = case(out, "Q-CONTRACTS-core", |r| {
        let counts = run_core_contracts(&mut h)?;
        env(
            !h.p.call_trace()
                .iter()
                .any(|s| s == crate::decode::qualification_trace::OVERFLOW),
            "core contract trace overflow",
        )?;
        r.verdict = Verdict::AssumptionHolds;
        r.detail = format!(
            "storage, reference and process contracts completed independently of anchors; {}; skipped contracts: {}",
            h.utun_handoff().utun_detail(),
            counts.skipped,
        );
        r.iterations = 1;
        Ok(())
    })?;
    let sweep_failures =
        h.p.call_trace()
            .iter()
            .filter(|row| row.starts_with("failed:processes:"))
            .cloned()
            .collect::<Vec<_>>();
    if !sweep_failures.is_empty() {
        write!(
            core.detail,
            "; process sweep failed attempts: {sweep_failures:?}"
        )?;
        save_case(out, &core)?;
    }
    let anchors = case(out, "Q-CONTRACTS-anchor", |r| {
        shared_anchor_clean(out)?;
        super::resources::journal_anchor(out, ANCHOR, end())
            .map_err(|e| environment_issue(e.to_string()))?;
        if let Err(error) = run_anchor_contracts(&mut h) {
            if super::super::contract_check::anchor_error_is_inconclusive(&error) {
                return Err(environment_issue(format!("anchor suite stopped: {error}")));
            }
            return Err(error.into());
        }
        r.verdict = Verdict::AssumptionHolds;
        r.detail = "anchor contracts completed with reviewed independent readback".into();
        r.iterations = 1;
        Ok(())
    })?;
    write_json(
        out,
        "native-contract-trace.json",
        &json!({"trace":h.p.call_trace(),"core":core,"anchors":anchors}),
    )?;
    let failures = h.p.take_pf_capture_failures();
    ensure(
        failures.is_empty(),
        &format!("capture failures: {failures:?}"),
    )?;
    env(
        !h.p.call_trace()
            .iter()
            .any(|s| s == crate::decode::qualification_trace::OVERFLOW),
        "native contracts trace overflow",
    )?;
    ensure(
        core.verdict != Verdict::ContractViolation && anchors.verdict != Verdict::ContractViolation,
        "shared native contract violation; inspect separate core and anchor verdicts",
    )?;
    env(
        core.verdict == Verdict::AssumptionHolds && anchors.verdict == Verdict::AssumptionHolds,
        "shared native suite incomplete; inspect separate verdicts",
    )?;
    r.iterations = 1;
    r.verdict = Verdict::AssumptionHolds;
    r.detail = format!(
        "shared native contract suite completed with reviewed independent readbacks; {}",
        h.utun_handoff().utun_detail(),
    );
    Ok(())
}

fn seed(p: &mut NativePlatform, join: bool) -> Result<()> {
    let mut state = Snapshot::initial(Some(501), p.boot_id());
    state.machine.join_intended = join;
    state.machine.hold = join;
    let bytes = snapshot::encode(1, &state)?;
    for copy in [Copy::A, Copy::B] {
        env(
            p.create_copy(copy, &bytes, deadline()) == WriteOutcome::Synced,
            "Q-E2E stopped at fresh-state storage seed before acquisition",
        )?;
    }
    Ok(())
}
fn engine(out: &Path, name: &str, join: bool) -> Result<Engine<NativePlatform>> {
    let root = out.join("r4-fixtures").join(name);
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let child = Path::new(super::super::child_stage::CHILD);
    match fs::symlink_metadata(child) {
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(environment_issue(format!(
                "pinned child path absent: {}",
                child.display()
            )));
        }
        Err(e) => {
            return Err(environment_issue(format!(
                "pinned child path inspection failed: {}: {e}",
                child.display()
            )));
        }
    }
    let mut p = platform(out, &root, child)?;
    // Exercise the exact engine child-pin path through both identity methods.
    let child_path = p.child_path().to_owned();
    let executable = p.executable_id(&child_path, deadline());
    let image = p.image_uuid(&child_path, deadline());
    write_json(
        out,
        &format!("{name}-child-pin.json"),
        &json!({"path":child,"executable_id":format!("{executable:?}"),"image_uuid":format!("{image:?}")}),
    )?;
    env(
        executable.is_ok() && image.is_ok(),
        "Q-E2E engine child pin unavailable: executable_id/image_uuid",
    )?;
    env(
        p.boot_id().is_some(),
        "Q-E2E stopped at boot identity before acquisition",
    )?;
    seed(&mut p, join)?;
    Engine::start(p)
        .map_err(|e| environment_issue(format!("engine startup refused: {:?}", e.outcome)))
}
fn mutations(trace: &[String]) -> Vec<&str> {
    trace
        .iter()
        .filter_map(|s| s.strip_prefix("pfctl:"))
        .map(|s| s.split(":stdin_sha256=").next().unwrap_or(s))
        .filter(|command| {
            command
                .split_whitespace()
                .any(|arg| matches!(arg, "-e" | "-E" | "-X" | "-f" | "-F" | "-d"))
        })
        .collect()
}
fn snapshot_pair(p: &mut NativePlatform) -> Result<[Snapshot; 2]> {
    let mut snapshots = vec![];
    for copy in [Copy::A, Copy::B] {
        let read = p.read_copy(copy, deadline());
        let CopyClass::V { snapshot, .. } = snapshot::classify_copy(read) else {
            return Err(environment_issue("engine durable copy incomplete"));
        };
        snapshots.push(snapshot);
    }
    snapshots
        .try_into()
        .map_err(|_| "snapshot pair length".into())
}
fn e2e(out: &Path, r: &mut CaseResult) -> Result<()> {
    let path = Path::new(super::super::child_stage::CHILD);
    let absent = super::super::child_stage::absent(path).map_err(environment_issue)?;
    write_json(
        out,
        "e2e-pinned-child-precheck.json",
        &json!({"name":format!("pinned child path absent: {}", path.display()),"passed":absent}),
    )?;
    env(
        absent,
        &format!("pinned child path already exists: {}", path.display()),
    )?;
    let source = child_pin()?;
    protected_path(&source, false)?;
    let bytes = fs::read(source)?;
    let (observation, cleanup) = super::super::contract_check::with_cleanup(
        &mut (),
        |()| -> Result<()> {
            super::super::child_stage::stage(&bytes, |row| {
                append(
                    out,
                    &serde_json::to_value(row).map_err(std::io::Error::other)?,
                )
                .map_err(|e| std::io::Error::other(e.to_string()))
            })
            .map_err(environment_issue)?;
            e2e_scenarios(out, r)
        },
        |()| super::resources::restore_child(out),
    );
    write_json(
        out,
        "e2e-child-cleanup.json",
        &json!({"observation_error":observation.as_ref().err().map(ToString::to_string),"cleanup":format!("{cleanup:?}")}),
    )?;
    cleanup.map_err(environment_issue)?;
    observation
}
#[allow(clippy::too_many_lines)] // Preserve the two engine scenarios and their positive/negative evidence in order.
fn e2e_scenarios(out: &Path, r: &mut CaseResult) -> Result<()> {
    let mut left = engine(out, "engine-left", false)?;
    let start = Instant::now();
    while Instant::now() < start + Duration::from_secs(10) {
        left.run_until_quiescent(1);
        let own = left.platform_mut().incarnation();
        if left.snapshot().helper.as_ref() == Some(&own)
            && left.mode() == crate::engine::Mode::Normal
            && left.is_quiescent()
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let trace = left.platform().call_trace();
    ensure(mutations(&trace).is_empty(), "Left engine mutated pf")?;
    ensure(!trace.iter().any(|c| c == "spawn"), "Left engine spawned")?;
    let own = left.platform_mut().incarnation();
    let copies = snapshot_pair(left.platform_mut())?;
    let committed = copies.iter().all(|s| s.helper.as_ref() == Some(&own));
    let child_path = left.platform().child_path().to_owned();
    let census = left.platform_mut().processes(deadline());
    let complete = match &census {
        Enumeration::Complete(procs) => !procs.iter().any(|p| {
            p.pid != own.pid
                && (p.pgid == own.pgid
                    || p.path.as_deref() == Some(child_path.as_path())
                    || crate::engine::PINNED_TOOLS
                        .iter()
                        .any(|pin| p.path.as_deref() == Some(Path::new(pin))))
        }),
        Enumeration::Incomplete(_) => false,
    };
    let needs = trace.iter().find_map(|c| {
        c.strip_prefix("failed:")
            .and_then(|s| s.strip_suffix(":native: not implemented"))
    });
    write_json(
        out,
        "e2e-left.json",
        &json!({"trace":trace,"committed_incarnation":committed,"complete_no_owned_survivors":complete,"census":format!("{census:?}"),"audit_methods":crate::platform::tests::LEFT_METHODS,"needs":needs}),
    )?;
    // Always run scenario 2 as well; scenario 1 uncertainty cannot pass it vacuously.
    let left_problem = trace
        .iter()
        .any(|s| s == crate::decode::qualification_trace::OVERFLOW)
        .then(|| "Left trace overflow".to_owned())
        .or_else(|| needs.map(|m| format!("needs {m} (native qualification pending)")))
        .or_else(|| (!committed || !complete).then(|| "Left startup/census incomplete".into()));
    drop(left);
    shared_anchor_clean(out)?;
    super::resources::journal_anchor(out, ANCHOR, end())
        .map_err(|e| environment_issue(e.to_string()))?;
    let mut join = engine(out, "engine-join", true)?;
    let started = join.platform_mut().now();
    let ticking_started = Instant::now();
    let bounded = ticking_started + Duration::from_secs(110);
    let mut ticks = 0_u64;
    while (join.platform_mut().now() < started + 60
        || ticking_started.elapsed() < Duration::from_secs(60))
        && Instant::now() < bounded
    {
        join.run_until_quiescent(1);
        ensure(
            !matches!(join.status().enforcement, verify::Verdict::Protected(_)),
            "install-failed engine published Protected",
        )?;
        if join.mode() != crate::engine::Mode::Starting {
            ensure(
                join.snapshot().machine.hold,
                "install-failed engine cleared durable hold",
            )?;
        }
        ticks += 1;
        thread::sleep(Duration::from_millis(20));
    }
    let seconds = join.platform_mut().now().saturating_sub(started);
    let trace = join.platform().call_trace();
    let acquisition_step_reached = crate::decode::qualification_trace::acquisition_reached(&trace);
    write_json(
        out,
        "e2e-join-precheck.json",
        &json!({"trace":trace,"mode":format!("{:?}",join.mode()),"restore_limitation":"-E-to-journal gap relies only on runner exclusivity and restoring the preflight pf state"}),
    )?;
    ensure(!trace.iter().any(|c| c == "spawn"), "Q-E2E spawned")?;
    ensure(
        crate::decode::qualification_trace::installed_candidates_safe(&trace),
        "install-failed engine offered Installed Protected verification",
    )?;
    ensure(
        super::super::contract_check::join_snapshot_writes_held(&trace),
        "Q-E2E durable write escaped hold before environment classification",
    )?;
    let first_stub = trace.iter().find(|c| c.starts_with("failed:"));
    let first = trace
        .iter()
        .find(|c| c.starts_with("failed:") || (c.starts_with("anchor:") && c.contains(":Err(")));
    ensure(
        !trace.iter().any(|c| c == "spawn"),
        "install-failed engine spawned",
    )?;
    let lockdown_load = format!("/sbin/pfctl -o none -a {ANCHOR} -f -");
    for command in mutations(&trace) {
        ensure(
            command == lockdown_load
                || command.starts_with("/sbin/pfctl -X ")
                || matches!(
                    command,
                    "/sbin/pfctl -F states" | "/sbin/pfctl -e" | "/sbin/pfctl -E"
                ),
            "install-failed engine used an unexpected pf mutation",
        )?;
    }
    let load_prefix = format!("pfctl:{lockdown_load}:stdin_sha256=");
    let expected_load = format!(
        "{load_prefix}{:x}",
        Sha256::digest(policy::render_lockdown().as_str().as_bytes())
    );
    ensure(
        trace
            .iter()
            .filter(|s| s.starts_with(&load_prefix))
            .all(|s| *s == expected_load),
        "install-failed engine loaded a policy other than input-free Lockdown",
    )?;
    env(
        !super::super::contract_check::startup_environment_failed(&trace),
        "Q-E2E startup tool/lock/storage environment incomplete",
    )?;
    ensure(
        first_stub.is_none_or(|c| {
            c.starts_with("failed:processes:")
                || c == "failed:poll_install_record:install record: no writer before 5a3"
                || c == "failed:read_install_record:install record: no writer before 5a3"
        }),
        "an earlier stub failure replaced the expected install refusal",
    )?;
    let copies = snapshot_pair(join.platform_mut())?;
    let durable_held = copies
        .iter()
        .all(|s| s.machine.hold && s.machine.previous_generation.is_none());
    let acquisition_audit = crate::decode::qualification_trace::acquisitions(&trace, &copies);
    let worker_context: Value = super::read_json(&out.join("contracts-context.json"))?;
    let every_write_held = super::super::contract_check::join_snapshot_writes_held(&trace);
    let load = trace
        .iter()
        .filter(|c| c.starts_with("anchor:Load:"))
        .collect::<Vec<_>>();
    let read = trace
        .iter()
        .filter(|c| c.starts_with("anchor:Inventory:") || c.starts_with("anchor:Filter:"))
        .collect::<Vec<_>>();
    write_json(
        out,
        "e2e-join.json",
        &json!({"trace":trace,"ticks":ticks,"engine_seconds":seconds,"selected_policy":format!("{:?}",join.machine().pre_tunnel_policy()),"install_failure":"install record: no writer before 5a3","first_failure":first,"first_stub_failure":first_stub,"wall_tick_ms":ticking_started.elapsed().as_millis(),"load_outcomes":load,"readback_outcomes":read,"snapshot_pair":copies,"durable_held":durable_held,"every_write_held":every_write_held,"status":format!("{:?}",join.status()),"ppid":worker_context["ppid"],"group_leader":worker_context["pid"] == worker_context["pgid"],"acquisition_audit":acquisition_audit,"acquisition_step_reached":acquisition_step_reached,"restore_limitation":"returned -E tokens journaled; pre-return/journal gap covered only by runner exclusivity and restoration of preflight pf state"}),
    )?;
    let capture_failures = join.platform_mut().take_pf_capture_failures();
    ensure(
        capture_failures.is_empty(),
        &format!("Q-E2E capture/journal failures: {capture_failures:?}"),
    )?;
    ensure(
        durable_held && every_write_held,
        "durable snapshot escaped install-failure hold",
    )?;
    if join.mode() != crate::engine::Mode::Starting {
        ensure(
            join.machine().pre_tunnel_policy() == policy::Kind::Lockdown,
            "install failure did not select input-free Lockdown",
        )?;
    }
    env(
        !trace
            .iter()
            .any(|s| s == crate::decode::qualification_trace::OVERFLOW),
        &format!(
            "Q-E2E trace overflow at pending step {:?}",
            join.machine().pending()
        ),
    )?;
    let acquisitions =
        acquisition_audit.map_err(|e| format!("reference acquisition contract: {e}"))?;
    if acquisition_step_reached {
        ensure(
            acquisitions > 0,
            "fresh-state acquisition step reached without reserved counted -E",
        )?;
    }
    env(
        join.mode() != crate::engine::Mode::Starting,
        &format!(
            "startup ownership/census incomplete at pending step {:?}",
            join.machine().pending()
        ),
    )?;
    env(
        !trace.iter().any(|s| s.starts_with("failed:processes:")),
        &format!(
            "incomplete process census at pending step {:?}",
            join.machine().pending()
        ),
    )?;
    env(
        first_stub.is_some(),
        &format!(
            "install refusal not reached at pending step {:?}",
            join.machine().pending()
        ),
    )?;
    env(
        acquisitions > 0,
        &format!(
            "Q-E2E stopped before acquisition at pending step {:?}; fresh-state counted acquisition not observed",
            join.machine().pending()
        ),
    )?;
    env(
        seconds >= 60 && ticks > 0 && ticking_started.elapsed() >= Duration::from_secs(60),
        "engine did not complete sixty seconds of ticks",
    )?;
    env(
        !load.is_empty() && !read.is_empty(),
        "Lockdown load/readback not both reached; inspect pending step and native stubs",
    )?;
    r.iterations = 1;
    env(
        first == first_stub
            || super::super::contract_check::first_anchor_failure_complete(&trace) == Some(true),
        "Q-E2E incomplete anchor command evidence",
    )?;
    ensure(
        first == first_stub,
        "startup D-3 containment failed before install refusal; inspect reviewed rows and pending step (contract requires early containment)",
    )?;
    if left_problem.is_none() && pfanchor::reviewed(&pftext::Build::system()?) {
        r.verdict = Verdict::AssumptionHolds;
    }
    r.detail = format!(
        "Left: {}; Join: install refusal and input-free Lockdown positively observed for {seconds}s; reserved counted acquisition audited; no spawn/Protected; reviewed load/read outcomes retained. Unhooked path supplies no blocking claim.",
        left_problem
            .unwrap_or_else(|| "committed, zero pf mutations/spawn, complete owned absence".into())
    );
    Ok(())
}

fn inventory(out: &Path, p: &mut NativePlatform, path: &str) -> Result<Value> {
    let parent = path.split_once('/').ok_or("anchor parent")?.0;
    let mut reads = vec![];
    for args in [
        vec!["-a", parent, "-sA"],
        vec!["-sA"],
        vec!["-a", path, "-sr"],
        vec!["-a", path, "-sn"],
        vec!["-a", path, "-sT"],
        vec!["-a", path, "-sA"],
        vec!["-a", path, "-sd"],
    ] {
        reads.push(raw(out, p, &args, &[])?);
    }
    Ok(serde_json::to_value(reads)?)
}
fn path_classes(out: &Path, p: &mut NativePlatform, path: &str) -> Result<Value> {
    let mut reads = vec![];
    for flag in ["-sr", "-sn", "-sT", "-sA", "-sd"] {
        reads.push(raw(out, p, &["-a", path, flag], &[])?);
    }
    Ok(serde_json::to_value(reads)?)
}
fn measure_remove(out: &Path, p: &mut NativePlatform, path: &str) -> Result<Value> {
    // Keep adapter success separate from raw harness cleanup measurements.
    // Both paths skip flushing after complete configuration absence.
    if path != ANCHOR {
        scoped(out, p, path)?;
        let absence = super::resources::anchor_read(out, path, end());
        return Ok(
            json!({"absence":super::super::contract_check::artifact_read_result(&absence),"gone":absence.is_ok_and(|a|a.is_none()),"inventory":inventory(out,p,path)?}),
        );
    }
    budget()?;
    let adapter = p.remove_anchor(deadline());
    budget()?;
    scoped(out, p, path)?;
    let absence = super::resources::anchor_read(out, path, end());
    Ok(
        json!({"adapter_ok":adapter.is_ok(),"adapter_result":format!("{adapter:?}"),"absence":super::super::contract_check::artifact_read_result(&absence),"gone":absence.is_ok_and(|a|a.is_none()),"inventory":inventory(out,p,path)?}),
    )
}
type Findings = Vec<(bool, String)>;
fn attempt(
    out: &Path,
    name: &str,
    findings: &mut Findings,
    operation: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let outcome = operation();
    let detail = outcome.as_ref().err().map(ToString::to_string);
    let violation = outcome
        .as_ref()
        .err()
        .is_some_and(|e| !e.is::<super::EnvironmentIssue>());
    write_json(
        out,
        &format!("anchor-outcome-{name}.json"),
        &json!({"outcome":detail,"contract_violation":violation}),
    )?;
    if let Some(detail) = detail {
        findings.push((violation, format!("{name}: {detail}")));
    }
    Ok(())
}
fn anchors(out: &Path, r: &mut CaseResult) -> Result<()> {
    let mut findings = Findings::new();
    attempt(out, "lifecycle", &mut findings, || anchor_lifecycle(out, r))?;
    write_json(out, "anchor-outcomes.json", &findings)?;
    ensure(
        !findings.iter().any(|(violation, _)| *violation),
        &format!("Q-ANCHOR violations: {findings:?}"),
    )?;
    env(
        findings.is_empty(),
        &format!("Q-ANCHOR measurements/environment: {findings:?}"),
    )
}
fn descendant_group_status(name: &str, outcome: Result<()>, findings: &mut Findings) -> String {
    if let Err(error) = outcome {
        findings.push((
            !error.is::<super::EnvironmentIssue>(),
            format!("{name}: {error}"),
        ));
        format!("{name} attempted, stopped: {error}")
    } else {
        format!("{name} attempted; outcomes recorded")
    }
}
fn descendants(out: &Path, r: &mut CaseResult) -> Result<()> {
    let mut findings = Findings::new();
    let mut layout = super::ruleset_abi::collect(out, end());
    let from_sdk_header = layout["pfioc_ruleset"]["from_sdk_header"]
        .as_bool()
        .unwrap_or(false);
    let abi_verdict = super::super::ruleset_abi::assess(&layout);
    if abi_verdict != Verdict::AssumptionHolds {
        findings.push((
            abi_verdict == Verdict::ContractViolation,
            format!("descendant ruleset ABI: {abi_verdict:?}"),
        ));
    }
    if let Err(error) = write_json(out, "descendant-abi.json", &layout) {
        findings.push((false, format!("ABI evidence write failed: {error}")));
    }
    let setup = child_pin().and_then(|child| platform(out, &out.join("r4-fixtures"), &child));
    let measurements = match setup {
        Ok(mut p) => {
            // Original journal authority is reused only after the between-case absence check.
            let optimizer = optimizer_controls(out, &mut p, &mut findings);
            let optimizer = descendant_group_status("optimizer controls", optimizer, &mut findings);
            let foreign = foreign_fixtures(out, &mut p, &mut findings);
            let foreign = descendant_group_status("foreign fixtures", foreign, &mut findings);
            let descendants = descendant_measurements(out, &mut p, &mut findings, r, &mut layout);
            let descendants =
                descendant_group_status("descendant fixtures", descendants, &mut findings);
            format!("{optimizer}; {foreign}; {descendants}")
        }
        Err(error) => {
            let detail = format!("measurements skipped: platform setup failed: {error}");
            findings.push((!error.is::<super::EnvironmentIssue>(), detail.clone()));
            detail
        }
    };
    let provenance = if from_sdk_header {
        "SDK header checked against XNU-published layout pins"
    } else {
        "XNU-published layout pin, not SDK-verified"
    };
    write!(
        &mut r.detail,
        "; {measurements}; ruleset ABI {abi_verdict:?}, from_sdk_header={from_sdk_header}: {provenance}; no descendant coverage flag promoted"
    )?;
    if let Err(error) = write_json(out, "descendant-outcomes.json", &findings) {
        findings.push((false, format!("descendant outcomes write failed: {error}")));
    }
    let verdict = super::super::desc_inventory::verdict(&findings);
    ensure(
        verdict != Verdict::ContractViolation,
        &format!("Q-DESCENDANTS violations: {findings:?}; {}", r.detail),
    )?;
    env(
        verdict != Verdict::Inconclusive,
        &format!(
            "Q-DESCENDANTS measurements/environment: {findings:?}; {}",
            r.detail
        ),
    )?;
    r.verdict = verdict;
    Ok(())
}
#[allow(clippy::too_many_lines)] // Keep both lifecycle conditions and measurements together.
fn anchor_lifecycle(out: &Path, r: &mut CaseResult) -> Result<()> {
    let mut p = platform(out, &out.join("r4-fixtures"), &child_pin()?)?;
    // Capture dummynet even if the later absence/journal step stops pass 1.
    for path in [ANCHOR, HOOKED] {
        let dummynet = raw(out, &mut p, &["-a", path, "-sd"], &[])?;
        write_json(
            out,
            &format!("{}.json", super::unique("anchor-dummynet-prejournal")),
            &json!({"anchor":path,"reviewed_text_rows":true,"evidence":dummynet}),
        )?;
    }
    let missing_parent = vec![
        raw(out, &mut p, &["-a", "scupper-qual", "-sA"], &[])?,
        raw(out, &mut p, &["-sA"], &[])?,
    ];
    write_json(
        out,
        "anchor-missing-parent.json",
        &json!({"reviewed_text_rows":true,"evidence":missing_parent}),
    )?;
    super::resources::journal_anchor(out, ANCHOR, end())
        .map_err(|e| environment_issue(e.to_string()))?;
    let first = policy::render_lockdown();
    let second = pretunnel_fixture()?;
    let mut gone_every_time = true;
    let mut adapter_every_time = true;
    let mut states_every_time = true;
    let mut state_issues = Vec::new();
    let reviewed = pfanchor::reviewed(&pftext::Build::system()?);
    for iteration in 0..20 {
        env(Instant::now() < end(), "Q-ANCHOR case budget exhausted")?;
        budget()?;
        let a = p.load_anchor(&first, deadline());
        budget()?;
        let a_read = p.read_anchor(deadline());
        budget()?;
        let a_raw = inventory(out, &mut p, ANCHOR)?;
        budget()?;
        let b = p.load_anchor(&second, deadline());
        budget()?;
        let b_read = p.read_anchor(deadline());
        budget()?;
        let b_raw = inventory(out, &mut p, ANCHOR)?;
        for (intended, observed) in [(&first, &a_read), (&second, &b_read)] {
            if let Ok(Some(observed)) = observed {
                ensure(
                    super::super::contract_check::readback(
                        pftext::Build::system()?.as_str(),
                        intended,
                        observed,
                    ) == Readback::Match,
                    "reviewed -o none golden Mismatch",
                )?;
            }
        }
        let remove = measure_remove(out, &mut p, ANCHOR)?;
        gone_every_time &= remove["gone"] == true;
        adapter_every_time &= a.is_ok()
            && a_read.as_ref().is_ok_and(Option::is_some)
            && b.is_ok()
            && b_read.as_ref().is_ok_and(Option::is_some)
            && remove["adapter_ok"] == true;
        write_json(
            out,
            &format!("anchor-lifecycle-{iteration:02}.json"),
            &json!({"a_source":first.as_str(),"a_load":format!("{a:?}"),"a_read":super::super::contract_check::artifact_read_result(&a_read),"a_read_raw":a_raw,"b_source":second.as_str(),"b_load":format!("{b:?}"),"b_read":super::super::contract_check::artifact_read_result(&b_read),"b_read_raw":b_raw,"remove":remove,"unhooked":true,"reviewed_text_rows":true}),
        )?;
        budget()?;
        ensure(p.fence() == Fence::Closed, "lifecycle tool not reaped")?;
        r.iterations += 1;
    }
    write_json(
        out,
        "anchor-lifecycle-summary.json",
        &json!({"gone_after_every_remove":gone_every_time,"qualification_eligible":reviewed,"reason":"configuration absence; namespace names may persist"}),
    )?;
    // The hooked case creates the only harness pass rule reached via stock hook.
    let traffic = hooked(out, &mut p)?;
    for iteration in 0..20 {
        env(Instant::now() < end(), "Q-ANCHOR case budget exhausted")?;
        if iteration != 0 {
            let rule = hook_rule(traffic.port);
            raw(out, &mut p, &["-a", HOOKED, "-f", "-"], rule.as_bytes())?;
            traffic.send_ten()?;
        }
        let before = inventory(out, &mut p, HOOKED)?;
        let states = raw(out, &mut p, &["-s", "states", "-v"], &[]).map_err(|e| e.to_string());
        let destination = traffic.receiver.local_addr()?;
        let state_read = states
            .as_ref()
            .map_err(environment_issue)
            .and_then(|states| known_id(states, traffic.source, destination, None));
        super::super::state_measure::continue_after_read(state_read, |known| {
            if let Err(error) = &known {
                state_issues.push(format!("hooked iteration {iteration}: {error}"));
            }
            let with_states = measure_remove(out, &mut p, HOOKED)?;
            let rule = hook_rule(traffic.port);
            raw(out, &mut p, &["-a", HOOKED, "-f", "-"], rule.as_bytes())?;
            traffic.send_ten()?;
            let counters = raw(out, &mut p, &["-a", HOOKED, "-vsr"], &[])?;
            budget()?;
            let state_flush = p.flush_states(deadline());
            budget()?;
            let after_flush = measure_remove(out, &mut p, HOOKED)?;
            states_every_time &= known.as_ref().is_ok_and(Option::is_some);
            gone_every_time &= with_states["gone"] == true && after_flush["gone"] == true;
            states_every_time &= state_flush.is_ok();
            write_json(
                out,
                &format!("anchor-hooked-{iteration:02}.json"),
                &json!({"exact_rule":rule,"datagrams_per_load":10,"before":before,"states":states,"known_state_tuple":known,"with_states":with_states,"counters_after_second_load":counters,"state_flush":format!("{state_flush:?}"),"after_state_flush":after_flush,"tuple_reused_across_iterations":true,"claim":"counter/state tuple presence measurement only; tuples are not identities; no ordering or blocking qualification"}),
            )?;
            Ok(())
        })?;
    }
    state_issues.extend(fall_scope(out, &mut p, &traffic)?);
    states_every_time &= state_issues.is_empty();
    env(
        !p.call_trace()
            .iter()
            .any(|s| s == crate::decode::qualification_trace::OVERFLOW),
        "Q-ANCHOR trace overflow",
    )?;
    if reviewed {
        r.verdict = if !gone_every_time {
            Verdict::AssumptionRefuted
        } else if adapter_every_time && states_every_time {
            Verdict::AssumptionHolds
        } else {
            Verdict::Inconclusive
        };
        r.detail = format!(
            "anchor removal lifetime only: gone_every_time={gone_every_time}; adapter_every_time={adapter_every_time}; states_every_time={states_every_time}; no reachability, ordering or blocking claim"
        );
    }
    write_json(
        out,
        "anchor-removal-all-conditions.json",
        &json!({"reviewed":reviewed,"gone_every_time":gone_every_time,"adapter_every_time":adapter_every_time,"states_every_time":states_every_time,"state_measurement_issues":state_issues}),
    )?;
    super::super::state_measure::finish_anchor(r, &state_issues, env)
}
fn adapter_measurement_complete(p: &NativePlatform, start: usize) -> Result<()> {
    env(
        !p.call_trace()
            .iter()
            .skip(start)
            .any(|row| row.starts_with("anchor_evidence:") && row.ends_with(":complete:false")),
        "fixture/control adapter cleanup evidence incomplete",
    )
}
fn shared_anchor_clean(out: &Path) -> Result<()> {
    let path = out.join("shared-anchor-cleanup-failure.json");
    env(
        !path.exists(),
        &format!(
            "shared anchor withheld after cleanup failure: {}",
            fs::read_to_string(path).unwrap_or_default()
        ),
    )
}
// Observe within the case budget, then clean with an independent adapter deadline
// even if a load completed as the case budget expired or a later capture failed.
fn fixture<T>(
    out: &Path,
    p: &mut NativePlatform,
    name: &str,
    observe: impl FnOnce(&mut NativePlatform) -> Result<T>,
) -> Result<T> {
    let (observation, (removed, after)) =
        super::super::contract_check::with_cleanup(p, observe, |p| {
            let d = Deadline(scupper_darwin::monotonic_raw().as_secs() + 8);
            let removed = p.remove_anchor(d);
            let after = p.read_anchor(Deadline(scupper_darwin::monotonic_raw().as_secs() + 8));
            (removed, after)
        });
    let record = json!({"fixture":name,"remove":format!("{removed:?}"),"after":super::super::contract_check::artifact_read_result(&after),"observation_error":observation.as_ref().err().map(ToString::to_string)});
    // Record contamination before any fallible final evidence write can return.
    if after != Ok(None) {
        write_json(out, "shared-anchor-cleanup-failure.json", &record)?;
    }
    write_json(out, &format!("anchor-fixture-{name}-cleanup.json"), &record)?;
    ensure(
        !super::super::contract_check::cleanup_contradicted(&removed, &after),
        "remove_anchor returned Ok without configuration absence",
    )?;
    // A failed observation must not hide a complete contract violation.
    let value = observation?;
    env(
        removed.is_ok() && after == Ok(None),
        &format!("{name} Leave-coverage gap / cleanup failure: {record}"),
    )?;
    Ok(value)
}
fn shared_anchor_authorized(out: &Path) -> Result<()> {
    shared_anchor_clean(out)?;
    env(
        super::resources::entries(out)?
            .iter()
            .any(|e| e.kind == "anchor" && e.path == ANCHOR),
        "shared anchor lacks original absence journal; fixture withheld",
    )
}
/// Each unreviewed control is retained even if an earlier control is rejected.
fn optimizer_controls(out: &Path, p: &mut NativePlatform, findings: &mut Findings) -> Result<()> {
    let addresses = (1..=10).map(|n| format!("192.0.2.{n}")).collect::<Vec<_>>();
    let source = format!(
        "block drop quick inet from any to {{ {} }}\n",
        addresses.join(", ")
    );
    let mut expected = String::new();
    for address in &addresses {
        writeln!(&mut expected, "block drop quick inet from any to {address}")?;
    }
    for optimizer in ["basic", "none"] {
        attempt(out, optimizer, findings, || {
            shared_anchor_authorized(out)?;
            fixture(out, p, optimizer, |p| {
                let trace_start = p.call_trace().len();
                let load = raw(
                    out,
                    p,
                    &["-o", optimizer, "-a", ANCHOR, "-f", "-"],
                    source.as_bytes(),
                )?;
                let filter = raw(out, p, &["-a", ANCHOR, "-sr"], &[])?;
                let tables = raw(out, p, &["-a", ANCHOR, "-sT"], &[])?;
                write_json(
                    out,
                    &format!("anchor-optimizer-{optimizer}.json"),
                    &json!({"source":source,"load":load,"filter":filter,"tables":tables,
                    "table_appeared":!tables.stdout.is_empty(),"expected_none_filter":expected,
                    "text_matches":filter.stdout == expected,"measurement_only":true,
                    "cleanup":"see fixture cleanup artifact"}),
                )?;
                env(
                    load.complete() && filter.complete() && tables.complete(),
                    "optimizer control incomplete/rejected",
                )?;
                adapter_measurement_complete(p, trace_start)?;
                env(
                    filter.stderr.as_bytes() == pftext::ALTQ_PREAMBLE
                        && tables.stderr.as_bytes() == pftext::ALTQ_PREAMBLE,
                    "optimizer show diagnostic measurement mismatch",
                )?;
                if optimizer == "none" {
                    env(
                        tables.stdout.is_empty() && filter.stdout == expected,
                        "optimizer unreviewed text measurement mismatch",
                    )?;
                }
                Ok(())
            })
        })?;
    }
    attempt(out, "overlap", findings, || {
        shared_anchor_authorized(out)?;
        fixture(out, p, "overlap", |p| {
            let trace_start = p.call_trace().len();
            let source = "pass in quick on lo0 inet proto tcp from 192.0.2.1 to 192.0.2.9 port 51820 no state\npass in quick on lo0 inet proto tcp from 192.0.2.0/24 to 192.0.2.9 port 51820 keep state (if-bound)\n";
            let expected = "pass in quick on lo0 inet proto tcp from 192.0.2.1 to 192.0.2.9 port = 51820 no state\npass in quick on lo0 inet proto tcp from 192.0.2.0/24 to 192.0.2.9 port = 51820 flags S/SA keep state (if-bound)\n";
            let load = raw(
                out,
                p,
                &["-o", "none", "-a", ANCHOR, "-f", "-"],
                source.as_bytes(),
            )?;
            let filter = raw(out, p, &["-a", ANCHOR, "-sr"], &[])?;
            write_json(
                out,
                "anchor-optimizer-overlap.json",
                &json!({"source":source,"expected":expected,"load":load,"filter":filter,
            "text_matches":filter.stdout == expected,"measurement_only":true}),
            )?;
            env(
                load.complete() && filter.complete(),
                "overlap control incomplete/rejected",
            )?;
            adapter_measurement_complete(p, trace_start)?;
            env(
                filter.stderr.as_bytes() == pftext::ALTQ_PREAMBLE && filter.stdout == expected,
                "overlap unreviewed text measurement mismatch",
            )
        })
    })
}

fn foreign_fixtures(out: &Path, p: &mut NativePlatform, findings: &mut Findings) -> Result<()> {
    let fixtures = [
        ("scrub", "scrub in all fragment reassemble\n"),
        (
            "nat",
            "nat on lo0 inet from 192.0.2.0/24 to any -> 198.51.100.9\n",
        ),
        (
            "rdr",
            "rdr on lo0 inet proto tcp from any to 192.0.2.9 port 80 -> 127.0.0.1 port 18080\n",
        ),
        (
            "binat",
            "binat on lo0 inet from 192.0.2.9 to any -> 198.51.100.9\n",
        ),
        (
            "nat64",
            "nat64 on lo0 inet6 from 2001:db8::/96 to any -> 192.0.2.9\n",
        ),
        (
            "dummynet",
            "dummynet in quick proto tcp to 192.0.2.9 pipe 1\n",
        ),
        ("empty-table", "table <q> persist\n"),
        (
            "referenced-table",
            "table <q> persist { 192.0.2.9 }\nblock drop quick from <q> to any\n",
        ),
    ];
    for (name, source) in fixtures {
        attempt(out, name, findings, || {
            shared_anchor_authorized(out)?;
            fixture(out, p, name, |p| {
                let trace_start = p.call_trace().len();
                let load = raw(
                    out,
                    p,
                    &["-o", "none", "-a", ANCHOR, "-f", "-"],
                    source.as_bytes(),
                )?;
                let raw_classes = inventory(out, p, ANCHOR)?;
                let read = p.read_anchor(deadline());
                write_json(
                    out,
                    &format!("anchor-foreign-{name}.json"),
                    &json!({"source":source,"load":load,"classes":raw_classes,"adapter_read":super::super::contract_check::artifact_read_result(&read),
                    "cleanup":"see fixture cleanup artifact","rejected":!load.complete()}),
                )?;
                env(
                    load.complete(),
                    &format!("{name} fixture spelling rejected/incomplete"),
                )?;
                adapter_measurement_complete(p, trace_start)?;
                env(
                    super::super::contract_check::measurement_complete(&raw_classes),
                    "foreign fixture raw class evidence incomplete",
                )?;
                env(
                    load.complete(),
                    "foreign load row measurement incomplete/rejected",
                )?;
                ensure(
                    read.is_err(),
                    &format!("{name} foreign content was not rejected"),
                )
            })
        })?;
    }
    Ok(())
}

fn measurement_attempt(
    out: &Path,
    name: &str,
    findings: &mut Findings,
    operation: impl FnOnce() -> Result<()>,
) -> Result<()> {
    attempt(out, name, findings, || {
        operation().map_err(|e| environment_issue(e.to_string()))
    })
}
// Disposable, unhooked subtree. Every result here is coverage measurement only.
#[allow(clippy::too_many_lines)] // Keep per-spelling setup, evidence and unconditional cleanup together.
fn descendant_measurements(
    out: &Path,
    p: &mut NativePlatform,
    findings: &mut Findings,
    r: &mut CaseResult,
    layout: &mut Value,
) -> Result<()> {
    const ROOT: &str = "scupper-qual/children";
    let mut coverage = super::super::ruleset_abi::Coverage::new();
    super::resources::journal_anchor(out, ROOT, end())
        .map_err(|e| environment_issue(e.to_string()))?;
    let mut cleanup_failure = None::<String>;
    let mut skipped = Vec::new();
    let mut next_parent = super::super::descendant_measure::FixtureNames::new();
    r.iterations = 0;
    for (name, source, suffix) in [
        (
            "named-inline",
            "anchor \"qi\" {\n pass quick on lo0 all no state\n}\n",
            "",
        ),
        ("wildcard", "anchor \"x/*\"\n", ""),
        ("grandchild", "anchor \"empty\"\n", ""),
        (
            "direct-underscore",
            "pass quick on lo0 all no state\n",
            "/_x",
        ),
        (
            "direct-grandchild-underscore",
            "pass quick on lo0 all no state\n",
            "/qchild/_x",
        ),
        ("named", "anchor \"qchild\"\n", ""),
        ("underscore", "anchor \"_qchild\"\n", ""),
        ("inline", "anchor { pass quick on lo0 all no state }\n", ""),
        (
            "inline-multiline",
            "anchor {\n pass quick on lo0 all no state\n}\n",
            "",
        ),
    ] {
        if name == "inline-multiline"
            && super::super::contract_check::inline_multiline_reviewed(
                pftext::Build::system()?.as_str(),
            )
        {
            skipped.push(name);
            coverage.complete = false;
            write_json(
                out,
                "anchor-children-inline-multiline-reviewed.json",
                &json!({"fixture_loaded":false,"reviewed":true,"provenance":"measurement-review.json: inline_multiline; pass-3 facts 1, 2, 4"}),
            )?;
            continue;
        }
        let parent = super::super::descendant_measure::fixture_parent(
            &mut next_parent,
            "/empty/grandchild".len(),
        )
        .map_err(environment_issue)?;
        let parent_name = parent
            .rsplit('/')
            .next()
            .ok_or_else(|| environment_issue("fixture parent name"))?;
        let mut inventory_findings = Vec::new();
        let mut enumeration_finished = false;
        measurement_attempt(out, &format!("children-{name}"), findings, || {
            env(
                cleanup_failure.is_none(),
                &format!("descendant fixture withheld after cleanup failure: {cleanup_failure:?}"),
            )?;
            let namespace = scupper_darwin::qual_pf_rulesets(ROOT);
            write_json(
                out,
                &format!("anchor-children-{name}-parent.json"),
                &json!({"parent":parent,"kernel_before":format!("{namespace:?}")}),
            )?;
            let namespace = namespace.map_err(environment_issue)?;
            env(
                namespace
                    .as_ref()
                    .is_none_or(|names| !names.iter().any(|name| name == parent_name)),
                "fresh descendant parent already exists",
            )?;
            super::resources::journal_measurement_target(out, &parent)
                .map_err(|e| environment_issue(e.to_string()))?;
            let target = format!("{parent}{suffix}");
            if target != parent {
                super::resources::journal_measurement_target(out, &target)
                    .map_err(|e| environment_issue(e.to_string()))?;
            }
            let (observation, cleanup) = super::super::contract_check::with_cleanup(
                p,
                |p| -> Result<()> {
                    if name == "grandchild" {
                        for path in [
                            format!("{parent}/empty"),
                            format!("{parent}/empty/grandchild"),
                        ] {
                            super::resources::journal_measurement_target(out, &path)
                                .map_err(|e| environment_issue(e.to_string()))?;
                        }
                    }
                    r.iterations += 1;
                    let load = raw(
                        out,
                        p,
                        &["-o", "none", "-a", &target, "-f", "-"],
                        source.as_bytes(),
                    )?;
                    let mut explicit = vec![target.clone()];
                    let grandchild_load = if name == "grandchild" {
                        let child_path = format!("{parent}/empty");
                        let grandchild_path = format!("{child_path}/grandchild");
                        explicit.push(grandchild_path.clone());
                        let child = raw(
                            out,
                            p,
                            &["-o", "none", "-a", &child_path, "-f", "-"],
                            b"anchor \"grandchild\"\n",
                        )?;
                        let grandchild = raw(
                            out,
                            p,
                            &["-o", "none", "-a", &grandchild_path, "-f", "-"],
                            b"pass quick on lo0 all no state\n",
                        )?;
                        let empty = raw(out, p, &["-a", &child_path, "-F", "rules"], &[])?;
                        Some(
                            json!({"child_load":child,"grandchild_load":grandchild,"empty_child":empty}),
                        )
                    } else {
                        None
                    };
                    // Explicit target reads cover creation hidden from both enumerators.
                    let before = measure_children(out, p, &parent, &explicit, &mut coverage)?;
                    inventory_findings
                        .extend(super::super::desc_inventory::findings(&json!(before)));
                    let mut flushes = vec![];
                    for row in before.iter().rev() {
                        let path = row["path"].as_str().ok_or("measurement path")?;
                        if !path.starts_with(&parent) {
                            continue;
                        }
                        within_budget(|| super::resources::recheck_foreign_tokens(out, end()))?;
                        if super::super::contract_check::unmodifiable_anchor(path) {
                            flushes.push(json!({"path":path,"flush_skipped":true,
                                "reason":"pfctl refuses _-anchor modification",
                                "after":path_classes(out, p, path)?}));
                            continue;
                        }
                        for class in ["rules", "nat", "Tables", "dummynet"] {
                            let flush = raw(out, p, &["-a", path, "-F", class], &[])?;
                            let classes = path_classes(out, p, path)?;
                            flushes.push(
                                json!({"path":path,"class":class,"flush":flush,"after":classes}),
                            );
                        }
                    }
                    let after = measure_children(out, p, &parent, &explicit, &mut coverage)?;
                    enumeration_finished = true;
                    inventory_findings
                        .extend(super::super::desc_inventory::findings(&json!(after)));
                    let reviewed_rejection = super::super::contract_check::descendant_rejection(
                        pftext::Build::system()?.as_str(),
                        name,
                        &load,
                    );
                    let measurement = json!({"parent":parent,"target":target,"source":source,"load":load,"grandchild_setup":grandchild_load,
                    "before":before,"scoped_flushes":flushes,"after":after,"measurement_only":true,"rejected_by_pfctl":load.exit_code.is_some_and(|rc| rc != 0) && !load.timed_out && !load.truncated,"reviewed_rejection":reviewed_rejection});
                    write_json(out, &format!("anchor-children-{name}.json"), &measurement)?;
                    env(
                        super::super::contract_check::descendant_measurement_complete(
                            pftext::Build::system()?.as_str(),
                            name,
                            &measurement,
                        ),
                        &format!(
                            "descendant {name} incomplete load, class, kernel enumeration or flush measurement"
                        ),
                    )
                },
                |_| super::resources::cleanup_measurement(out, &parent),
            );
            if let Err(error) = &cleanup {
                cleanup_failure = Some(error.to_string());
                if name == "inline-multiline" {
                    write_json(
                        out,
                        "inline-multiline-declared-restore-failure.json",
                        &json!({"path":parent,
                        "declared_restore_failure":format!("unreviewed inline-multiline cleanup failed; configuration absence not established: {error}")}),
                    )?;
                }
            }
            write_json(
                out,
                &format!("anchor-children-{name}-cleanup.json"),
                &json!({"observation_error":observation.as_ref().err().map(ToString::to_string),"cleanup":format!("{cleanup:?}")}),
            )?;
            cleanup
                .map_err(|e| environment_issue(format!("children-{name} cleanup failure: {e}")))?;
            observation
        })?;
        coverage.complete &= enumeration_finished;
        coverage.record(layout);
        // A partial record cannot claim completion before all fixtures were visited.
        layout["enumeration_complete"] = json!(false);
        write_json(out, "descendant-abi.json", layout)?;
        findings.extend(
            inventory_findings
                .into_iter()
                .map(|finding| (true, finding)),
        );
    }
    coverage.record(layout);
    write_json(out, "descendant-abi.json", layout)?;
    let length_detail =
        path_length_measurements(out, p, findings, &mut next_parent, &mut cleanup_failure)
            .map_err(environment_issue)?;
    r.detail = format!(
        "{} descendant fixtures attempted; skipped fixtures: {skipped:?}; {length_detail}",
        r.iterations
    );
    Ok(())
}

struct PathLengthIo<'a> {
    out: &'a Path,
    platform: &'a mut NativePlatform,
}
impl super::super::descendant_measure::LengthIo for PathLengthIo<'_> {
    type Error = Box<dyn std::error::Error>;
    fn remaining(&self) -> Duration {
        CASE_END.with(|limit| {
            limit.get().map_or(Duration::from_secs(180), |end| {
                end.saturating_duration_since(Instant::now())
            })
        })
    }
    fn fresh(&mut self, fixture: &super::super::descendant_measure::LengthFixture) -> Result<()> {
        super::resources::fresh_length_sample(self.out, fixture, end())
    }
    fn journal(&mut self, path: &str) -> Result<()> {
        super::resources::journal_measurement_target(self.out, path)
    }
    fn load(&mut self, path: &str, source: &str) -> Result<Evidence> {
        raw(
            self.out,
            self.platform,
            &["-o", "none", "-a", path, "-f", "-"],
            source.as_bytes(),
        )
    }
    fn cleanup(&mut self, fixture: &super::super::descendant_measure::LengthFixture) -> Result<()> {
        super::resources::cleanup_length_sample(self.out, fixture)
    }
}

fn path_length_measurements(
    out: &Path,
    p: &mut NativePlatform,
    findings: &mut Findings,
    next_parent: &mut super::super::descendant_measure::FixtureNames,
    cleanup_failure: &mut Option<String>,
) -> Result<String> {
    use super::super::descendant_measure::{LENGTHS, length_detail, length_fixture, length_sample};
    let mut rows = Vec::new();
    let mut skipped = Vec::new();
    let mut costs = Vec::new();
    let mut budget_stopped = false;
    for nested in [false, true] {
        for length in LENGTHS {
            let mode = if nested { "nested" } else { "direct" };
            let name = format!("children-path-length-{mode}-{length}");
            if budget_stopped {
                skipped.push(json!({"length":length,"nested":nested,"reason":"remaining budget below 30-second margin"}));
                continue;
            }
            let started = Instant::now();
            measurement_attempt(out, &name, findings, || {
                let fixture =
                    length_fixture(next_parent, length, nested).map_err(environment_issue)?;
                env(
                    cleanup_failure.is_none(),
                    &format!(
                        "path-length fixture withheld after cleanup failure: {cleanup_failure:?}"
                    ),
                )?;
                let result = match length_sample(&mut PathLengthIo { out, platform: p }, &fixture) {
                    Ok(Some(result)) => result,
                    Ok(None) => {
                        budget_stopped = true;
                        skipped.push(json!({"length":length,"nested":nested,"reason":"remaining budget below 30-second margin"}));
                        return Ok(());
                    }
                    Err(error) => {
                        skipped.push(json!({"length":length,"nested":nested,"reason":error.to_string(),"environment_issue":true}));
                        return Err(environment_issue(error));
                    }
                };
                if let Err(error) = &result.cleanup {
                    *cleanup_failure = Some(error.to_string());
                }
                let observation_error = result.observation.as_ref().err().map(ToString::to_string);
                let mut row = result.observation.unwrap_or_else(|_| {
                    json!({
                    "parent":fixture.parent,"target":fixture.target,"length":length,
                    "nested":nested,"measurement_only":true})
                });
                let elapsed_ms = started.elapsed().as_millis();
                row["elapsed_before_evidence_write_ms"] = json!(elapsed_ms);
                costs.push(format!("{mode}-{length}={elapsed_ms}ms"));
                row["observation_error"] = json!(observation_error);
                row["cleanup"] = json!(format!("{:?}", result.cleanup));
                write_json(out, &format!("anchor-{name}.json"), &row)?;
                let capture_complete = row["capture_complete"] == true;
                rows.push(row);
                result
                    .cleanup
                    .map_err(|e| environment_issue(format!("{name} cleanup failure: {e}")))?;
                env(
                    observation_error.is_none() && capture_complete,
                    &format!("{name} capture incomplete: {observation_error:?}"),
                )
            })?;
        }
    }
    let detail = format!(
        "{}; recorded {}/10 samples; skipped lengths: {skipped:?}; per-sample cost (freshness/load/cleanup; excludes sample-row evidence write): {}",
        length_detail(&rows),
        rows.len(),
        costs.join(", ")
    );
    write_json(
        out,
        "anchor-children-path-length-summary.json",
        &json!({"samples":rows,"skipped":skipped,"costs":costs,"detail":detail,"measurement_only":true}),
    )?;
    Ok(detail)
}

fn kernel_comparison(
    path: &str,
    listing: &Evidence,
    before: std::result::Result<Option<Vec<String>>, String>,
) -> Value {
    let text = super::super::desc_inventory::text_names(path, listing);
    let after = scupper_darwin::qual_pf_rulesets(path).map_err(|error| error.to_string());
    super::super::desc_inventory::compare(path, text, before, after)
}

fn measure_children(
    out: &Path,
    p: &mut NativePlatform,
    root: &str,
    explicit: &[String],
    coverage: &mut super::super::ruleset_abi::Coverage,
) -> Result<Vec<Value>> {
    let mut pending = std::collections::BTreeMap::from([(root.to_owned(), 0)]);
    // Include every ancestor and a direct target even when enumeration omits it.
    for target in explicit {
        let mut path = target.as_str();
        while path.starts_with(root) {
            let depth = path[root.len()..].bytes().filter(|b| *b == b'/').count();
            pending.insert(path.to_owned(), depth);
            let Some((parent, _)) = path.rsplit_once('/') else {
                break;
            };
            path = parent;
        }
    }
    let mut reads = vec![];
    let mut visited = BTreeSet::new();
    for ancestor in ["", "scupper-qual", "scupper-qual/children"] {
        let kernel_before = scupper_darwin::qual_pf_rulesets(ancestor).map_err(|e| e.to_string());
        let listing = if ancestor.is_empty() {
            raw(out, p, &["-sA"], &[])?
        } else {
            raw(out, p, &["-a", ancestor, "-sA"], &[])?
        };
        let comparison = kernel_comparison(ancestor, &listing, kernel_before);
        let row = json!({"path":ancestor,"inventory":listing,"kernel":comparison});
        coverage.observe(root, std::slice::from_ref(&row));
        reads.push(row);
    }
    while let Some((path, depth)) = pending.pop_first() {
        if !visited.insert(path.clone()) {
            continue;
        }
        env(
            depth <= 8 && visited.len() <= 64,
            "descendant measurement bound exceeded",
        )?;
        let kernel_before = scupper_darwin::qual_pf_rulesets(&path).map_err(|e| e.to_string());
        let classes = path_classes(out, p, &path)?;
        let listing: Evidence = serde_json::from_value(classes[3].clone())?;
        let comparison = kernel_comparison(&path, &listing, kernel_before);
        let row = json!({"path":path,"classes":classes,"kernel":comparison});
        write_json(
            out,
            &format!("{}.json", super::unique("children-classes")),
            &row,
        )?;
        coverage.observe(root, std::slice::from_ref(&row));
        // Visit the union, retaining the exact difference in the row above.
        for key in ["text_names", "kernel_names"] {
            if let Some(names) = comparison[key].as_array() {
                for name in names.iter().filter_map(Value::as_str) {
                    let child = format!("{path}/{name}");
                    if !visited.contains(&child) {
                        pending.insert(child, depth + 1);
                    }
                }
            }
        }
        reads.push(row);
    }
    Ok(reads)
}

struct UdpTraffic {
    sender: UdpSocket,
    receiver: UdpSocket,
    port: u16,
    source: SocketAddr,
}
impl UdpTraffic {
    fn send_ten(&self) -> Result<()> {
        for _ in 0..10 {
            self.sender
                .send_to(b"scupper-qual", self.receiver.local_addr()?)?;
        }
        let mut buffer = [0_u8; 128];
        for _ in 0..10 {
            self.receiver.recv_from(&mut buffer)?;
        }
        Ok(())
    }
}
fn hook_rule(port: u16) -> String {
    format!(
        "pass quick on lo0 inet proto udp from 127.0.0.1 to 127.0.0.1 port {port} keep state label \"scupper-qual\"\n"
    )
}
fn hooked(out: &Path, p: &mut NativePlatform) -> Result<UdpTraffic> {
    super::resources::journal_anchor(out, HOOKED, end())
        .map_err(|e| environment_issue(e.to_string()))?;
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.set_write_timeout(Some(Duration::from_secs(2)))?;
    let port = receiver.local_addr()?.port();
    let source = sender.local_addr()?;
    let rule = hook_rule(port);
    let load = raw(out, p, &["-a", HOOKED, "-f", "-"], rule.as_bytes())?;
    env(load.complete(), "hooked raw rule load incomplete")?;
    budget()?;
    let enabled = p.enable_pf(deadline());
    budget()?;
    let traffic = UdpTraffic {
        sender,
        receiver,
        port,
        source,
    };
    traffic.send_ten()?;
    let counters = raw(out, p, &["-a", HOOKED, "-vsr"], &[])?;
    let states = raw(out, p, &["-s", "states", "-v"], &[])?;
    write_json(
        out,
        &format!("{}.json", super::unique("hooked-traffic")),
        &json!({"rule":rule,"load":load,"anonymous_enable":format!("{enabled:?}"),"source":source,"destination_port":port,"datagrams":10,"counters":counters,"states":states}),
    )?;
    Ok(traffic)
}
fn fall_scope(out: &Path, p: &mut NativePlatform, traffic: &UdpTraffic) -> Result<Vec<String>> {
    super::resources::journal_anchor(out, SENTINEL, end())
        .map_err(|e| environment_issue(e.to_string()))?;
    let sentinel=b"table <scupper_qual_sentinel> persist { 192.0.2.123 }\nblock drop quick from <scupper_qual_sentinel> to any\n";
    let loaded = raw(out, p, &["-a", SENTINEL, "-f", "-"], sentinel)?;
    env(loaded.complete(), "sentinel load incomplete")?;
    // Create known state traffic with the hooked rule, after a checked absence.
    super::resources::journal_anchor(out, HOOKED, end())
        .map_err(|e| environment_issue(e.to_string()))?;
    let rule = hook_rule(traffic.port);
    raw(out, p, &["-a", HOOKED, "-f", "-"], rule.as_bytes())?;
    traffic.send_ten()?;
    // Measure -F all on an existing child, rather than an absent ruleset that
    // might reject the request before reaching any global flush implementation.
    let target = raw(
        out,
        p,
        &["-a", ANCHOR, "-f", "-"],
        policy::render_lockdown().as_str().as_bytes(),
    )?;
    env(target.complete(), "F-all target load incomplete")?;
    let rule_args = ["-a", SENTINEL, "-sr"];
    let table_args = ["-a", SENTINEL, "-t", "scupper_qual_sentinel", "-T", "show"];
    let sentinel_rule_before = raw(out, p, &rule_args, &[])?;
    let sentinel_table_before = raw(out, p, &table_args, &[])?;
    let states_before = raw(out, p, &["-s", "states", "-v"], &[]).map_err(|e| e.to_string());
    let destination = traffic.receiver.local_addr()?;
    let before_read = states_before
        .as_ref()
        .map_err(environment_issue)
        .and_then(|states| known_id(states, traffic.source, destination, None));
    super::super::state_measure::continue_after_read(before_read, |known_before| {
        let before = json!({"target":inventory(out,p,ANCHOR)?,"sentinel":inventory(out,p,SENTINEL)?,"sentinel_rule":sentinel_rule_before,"sentinel_table_entries":sentinel_table_before,"states":states_before,"known_state_tuple":known_before,"info":raw(out,p,&["-s","info"],&[])?,"counters":raw(out,p,&["-a",HOOKED,"-vsr"],&[])?});
        within_budget(|| super::resources::recheck_foreign_tokens(out, end()))?;
        let all = raw(out, p, &["-a", ANCHOR, "-F", "all"], &[])?;
        let sentinel_rule_after = raw(out, p, &rule_args, &[])?;
        let sentinel_table_after = raw(out, p, &table_args, &[])?;
        let states_after = raw(out, p, &["-s", "states", "-v"], &[]).map_err(|e| e.to_string());
        let after_read = states_after
            .as_ref()
            .map_err(environment_issue)
            .and_then(state_ids);
        super::super::state_measure::continue_after_read(after_read, |after_ids| {
            let known_survived = known_before
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .and_then(|id| after_ids.as_ref().ok().map(|ids| ids.contains(id)));
            let state_issues = [
                known_before
                    .as_ref()
                    .err()
                    .map(|e| format!("F-all before: {e}")),
                after_ids
                    .as_ref()
                    .err()
                    .map(|e| format!("F-all after: {e}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
            let after = json!({"target":inventory(out,p,ANCHOR)?,"sentinel":inventory(out,p,SENTINEL)?,"sentinel_rule":sentinel_rule_after,"sentinel_table_entries":sentinel_table_after,"states":states_after,"parsed_state_tuples":after_ids,"known_state_survived":known_survived,"info":raw(out,p,&["-s","info"],&[])?,"counters":raw(out,p,&["-a",HOOKED,"-vsr"],&[])?});
            let changed_rule = super::super::contract_check::sentinel_changed(
                &sentinel_rule_before,
                &sentinel_rule_after,
            );
            let changed_table = super::super::contract_check::sentinel_changed(
                &sentinel_table_before,
                &sentinel_table_after,
            );
            write_json(
                out,
                "anchor-F-all-scope.json",
                &json!({"before":before,"command":all,"after":after,"state_measurement_issues":state_issues,"changed":{"foreign_rule":changed_rule,"foreign_table_entries":changed_table,"known_state_removed":known_survived.map(|survived| !survived),"info_output":before["info"]["stdout"]!=after["info"]["stdout"],"hooked_rule_counters":before["counters"]["stdout"]!=after["counters"]["stdout"]},"measurement_only":true}),
            )?;
            scoped(out, p, ANCHOR)?;
            scoped(out, p, SENTINEL)?;
            scoped(out, p, HOOKED)?;
            Ok(state_issues)
        })
    })
}

struct TcpTraffic {
    client: TcpStream,
    server: TcpStream,
    listener: TcpListener,
    source: SocketAddr,
    destination: SocketAddr,
}
fn tcp(listener: TcpListener, feth: bool) -> Result<TcpTraffic> {
    use std::os::fd::AsFd;
    let destination = listener.local_addr()?;
    let socket = socket2::Socket::new(
        if destination.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if feth {
        let index = scupper_darwin::interface_index("feth0")?;
        scupper_darwin::qual_ipv4_bound_interface(socket.as_fd(), index)?;
        socket.bind(&"198.18.0.1:0".parse::<SocketAddr>()?.into())?;
    }
    socket.connect_timeout(&destination.into(), Duration::from_secs(2))?;
    let mut client: TcpStream = socket.into();
    client.set_write_timeout(Some(Duration::from_secs(2)))?;
    client.write_all(b"scupper-qual")?;
    listener.set_nonblocking(true)?;
    let until = Instant::now() + Duration::from_secs(2);
    let server = loop {
        match listener.accept() {
            Ok((server, _)) => break server,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error.into()),
        }
    };
    server.set_nonblocking(false)?;
    server.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut server = server;
    let mut bytes = [0_u8; 12];
    server.read_exact(&mut bytes)?;
    thread::sleep(Duration::from_millis(250));
    let source = client.local_addr()?;
    Ok(TcpTraffic {
        client,
        server,
        listener,
        source,
        destination,
    })
}
fn state_rows(e: &Evidence) -> Result<Vec<super::super::state_measure::State>> {
    env(e.complete(), "unfiltered state listing incomplete")?;
    let build = pftext::Build::system()?;
    env(
        pftext::BUILDS.contains(&build.as_str()),
        "state measurement build unknown",
    )?;
    pftext::read(&build, 0, e.stdout.as_bytes(), e.stderr.as_bytes())
        .map_err(|_| environment_issue("unfiltered state listing diagnostics unpinned"))?;
    super::super::state_measure::parse(build.as_str(), &e.stdout).map_err(environment_issue)
}
// -vv identities are observed separately from the tuple-based verdict.
fn vv_measurement(out: &Path, p: &mut NativePlatform) -> Value {
    match within_budget(|| super::pf::raw_input(out, p, &["-s", "states", "-vv"], &[], end())) {
        Err(error) => json!({"error":error.to_string(),"parsed":false}),
        Ok(evidence) => {
            let observed = (|| -> std::result::Result<_, String> {
                if !evidence.complete() {
                    return Err("incomplete -vv listing".into());
                }
                let build = pftext::Build::system().map_err(|e| e.to_string())?;
                pftext::read(
                    &build,
                    0,
                    evidence.stdout.as_bytes(),
                    evidence.stderr.as_bytes(),
                )
                .map_err(|e| e.to_string())?;
                super::super::state_measure::measure_vv(build.as_str(), &evidence.stdout)
                    .map_err(str::to_owned)
            })();
            match observed {
                Ok(tuples) => json!({"raw":evidence,"parsed":true,"tuples":tuples}),
                Err(error) => json!({"raw":evidence,"parsed":false,"error":error}),
            }
        }
    }
}
fn vv_stability(samples: &[Value]) -> Value {
    let keys = samples
        .iter()
        .filter_map(|s| s["tuples"].as_object())
        .flat_map(|map| map.keys().cloned())
        .collect::<BTreeSet<_>>();
    let complete = samples.iter().all(|s| s["parsed"] == true);
    json!(
        keys.into_iter()
            .map(|tuple| {
                let ids = samples
                    .iter()
                    .map(|s| s["tuples"][&tuple].clone())
                    .collect::<Vec<_>>();
                let stable = complete.then(|| ids.iter().all(|id| !id.is_null() && *id == ids[0]));
                json!({"tuple":tuple,"id_creatorid_samples":ids,"stable":stable})
            })
            .collect::<Vec<_>>()
    )
}

fn state_ids(e: &Evidence) -> Result<BTreeSet<String>> {
    Ok(state_rows(e)?.into_iter().map(|s| s.identity).collect())
}
fn known_id(
    e: &Evidence,
    source: SocketAddr,
    destination: SocketAddr,
    interface: Option<&str>,
) -> Result<Option<String>> {
    super::super::state_measure::known_read(state_rows(e), source, destination, interface)
}
fn feth(out: &Path, p: &mut NativePlatform) -> Result<()> {
    let list = invoke_before("/sbin/ifconfig", &["-l"], end());
    env(
        list.complete()
            && !list
                .stdout
                .split_whitespace()
                .any(|s| matches!(s, "feth0" | "feth1")),
        "feth0/feth1 already present or inventory incomplete",
    )?;
    for name in ["feth0", "feth1"] {
        append(out, &json!({"kind":"feth","path":name}))?;
        let e = invoke_before("/sbin/ifconfig", &[name, "create"], end());
        write_json(out, &format!("{name}-create.json"), &e)?;
        env(e.complete(), "feth create unavailable")?;
    }
    for args in [
        vec!["feth0", "peer", "feth1"],
        vec!["feth0", "inet", "198.18.0.1/30", "up"],
        vec!["feth1", "inet", "198.18.0.2/30", "up"],
    ] {
        let e = invoke_before("/sbin/ifconfig", &args, end());
        write_json(out, &format!("{}.json", super::unique("feth-config")), &e)?;
        env(e.complete(), "feth configuration unavailable")?;
    }
    // Raw, unhooked qualification anchor never supplies connectivity proof.
    // Stock rules decide whether these local TCP packets create floating states.
    let info = raw(out, p, &["-s", "info"], &[])?;
    write_json(out, "feth-pf-before.json", &info)?;
    Ok(())
}
fn flush_outcome(result: Result<()>) -> super::super::flush_check::Outcome {
    super::super::flush_check::Outcome::capture(result, |error| {
        error.is::<super::EnvironmentIssue>()
    })
}
#[allow(clippy::unnecessary_wraps)] // Case dispatch requires this signature; failures are stored as outcomes.
fn flush(out: &Path, r: &mut CaseResult) -> Result<()> {
    let mut outcomes = super::super::flush_check::Outcomes::run(
        || child_pin().and_then(|child| platform(out, &out.join("r4-fixtures"), &child)),
        |p| flush_measurement(out, p),
        |_| flush_cleanup(out),
        |error| error.is::<super::EnvironmentIssue>(),
    );
    let cleanup_record = json!({"main":outcomes.main,"cleanup":outcomes.cleanup});
    if let Err(error) = write_json(out, "flush-cleanup.json", &cleanup_record) {
        outcomes.cleanup = super::super::flush_check::Outcome::checks([
            outcomes.cleanup,
            flush_outcome(Err(error)),
        ]);
    }
    if let Err(error) = write_json(out, "flush-outcomes.json", &outcomes) {
        outcomes.cleanup = super::super::flush_check::Outcome::checks([
            outcomes.cleanup,
            flush_outcome(Err(error)),
        ]);
        // A transient write failure may still allow the final evidence to be saved.
        let _ = write_json(out, "flush-outcomes.json", &outcomes);
    }
    r.verdict = outcomes.verdict();
    r.iterations = u32::from(outcomes.main.status == super::super::flush_check::Status::Ok);
    r.detail = outcomes.detail();
    Ok(())
}
fn flush_cleanup(out: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    super::resources::recheck_foreign_tokens(out, deadline)?;
    let entries = super::resources::entries(out)?;
    let mut failures = Vec::new();
    for path in [HOOKED, SENTINEL] {
        if entries.iter().any(|e| e.kind == "anchor" && e.path == path) {
            for class in ["rules", "nat", "Tables", "dummynet"] {
                let e = super::invoke_before("/sbin/pfctl", &["-a", path, "-F", class], deadline);
                write_json(
                    out,
                    &format!("{}.json", super::unique("flush-fixture-cleanup")),
                    &e,
                )?;
                if !e.complete() {
                    failures.push(format!("{path} {class}: incomplete cleanup"));
                }
            }
            let after = super::resources::anchor_read(out, path, deadline);
            if after != Ok(None) {
                failures.push(format!(
                    "{path} final read: {}",
                    super::super::contract_check::artifact_read_result(&after)
                ));
            }
        }
    }
    for name in ["feth0", "feth1"] {
        if entries.iter().any(|e| e.kind == "feth" && e.path == name) {
            let e = invoke_before("/sbin/ifconfig", &[name, "destroy"], deadline);
            write_json(out, &format!("{name}-flush-cleanup.json"), &e)?;
            if !e.complete() {
                failures.push(format!("{name}: incomplete cleanup"));
            }
        }
    }
    env(
        failures.is_empty(),
        &format!("Q-FLUSH cleanup: {failures:?}"),
    )
}
#[allow(clippy::too_many_lines)] // Keep socket lifetimes and flush measurements together.
fn flush_measurement(
    out: &Path,
    p: &mut NativePlatform,
) -> Result<super::super::flush_check::Outcomes> {
    let udp = hooked(out, p)?;
    feth(out, p)?;
    super::resources::journal_anchor(out, SENTINEL, end())
        .map_err(|e| environment_issue(e.to_string()))?;
    let listen4 = TcpListener::bind("127.0.0.1:0")?;
    let listen6 = TcpListener::bind("[::1]:0")?;
    let listen_feth = TcpListener::bind("198.18.0.2:0")?;
    let rules = format!(
        "pass quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port {} keep state label \"scupper-qual-tcp4\"\npass quick on lo0 inet6 proto tcp from ::1 to ::1 port {} keep state label \"scupper-qual-tcp6\"\npass quick on feth0 inet proto tcp from 198.18.0.1 to 198.18.0.2 port {} keep state label \"scupper-qual-feth\"\n",
        listen4.local_addr()?.port(),
        listen6.local_addr()?.port(),
        listen_feth.local_addr()?.port()
    );
    let load = raw(out, p, &["-a", SENTINEL, "-f", "-"], rules.as_bytes())?;
    env(load.complete(), "TCP measurement rules failed to load")?;
    let ipv4 = tcp(listen4, false)
        .map_err(|e| environment_issue(format!("IPv4 TCP fixture unavailable: {e}")))?;
    let ipv6 = tcp(listen6, false)
        .map_err(|e| environment_issue(format!("IPv6 TCP fixture unavailable: {e}")))?;
    let feth_traffic = tcp(listen_feth, true)
        .map_err(|e| environment_issue(format!("bound feth TCP fixture unavailable: {e}")))?;
    let counters = raw(out, p, &["-a", SENTINEL, "-vvsr"], &[])?;
    write_json(
        out,
        "flush-tcp-counters.json",
        &json!({"rules":rules,"counters":counters,"feth_source_bound_interface":"feth0"}),
    )?;
    let vv_before = (0..3).map(|_| vv_measurement(out, p)).collect::<Vec<_>>();
    write_json(
        out,
        "flush-vv-before.json",
        &json!({"samples":vv_before,
        "stability_per_tuple":vv_stability(&vv_before),"measurement_only":true}),
    )?;
    let before = raw(out, p, &["-s", "states", "-v"], &[])?;
    let flows = [
        ("udp-lo0", udp.source, udp.receiver.local_addr()?, None),
        ("tcp-lo0-v4", ipv4.source, ipv4.destination, None),
        ("tcp-lo0-v6", ipv6.source, ipv6.destination, None),
        (
            "tcp-feth",
            feth_traffic.source,
            feth_traffic.destination,
            None,
        ),
    ];
    let mut known = BTreeSet::new();
    let mut missing = vec![];
    for (name, source, destination, interface) in flows {
        if let Some(id) = known_id(&before, source, destination, interface)? {
            known.insert(id);
        } else {
            missing.push(name);
        }
    }
    // Keep all sockets alive but quiescent through every state measurement.
    let keep_alive = (
        &ipv4.client,
        &ipv4.server,
        &ipv4.listener,
        &ipv6.client,
        &ipv6.server,
        &ipv6.listener,
        &feth_traffic.client,
        &feth_traffic.server,
        &feth_traffic.listener,
    );
    let all_before = state_ids(&before)?;
    let attempted = missing.is_empty() && known.len() == 4;
    let result = if attempted {
        p.flush_states(deadline())
    } else {
        Err(SysError::Failed(
            "known test state absent; adapter flush not attempted",
        ))
    };
    ensure(p.fence() == Fence::Closed, "state flush tool not reaped")?;
    let after = raw(out, p, &["-s", "states", "-v"], &[])?;
    let remaining = state_ids(&after)?;
    write_json(
        out,
        "flush-known-states.json",
        &json!({"known_tuples":known,"missing_known_flows":missing,"all_before":all_before,"before":before,"adapter_call_attempted":attempted,"adapter_result":format!("{result:?}"),"after":after,"known_survivors":known.intersection(&remaining).collect::<Vec<_>>(),"all_sockets_quiescent":true,"ownership_exception":"foreign states destroyed irreversibly; restore cannot return them"}),
    )?;
    let mut outcomes = super::super::flush_check::Outcomes::measure(
        p,
        |p| {
            super::super::flush_check::Outcome::checks([
                flush_outcome(env(
                    missing.is_empty() && known.len() == 4,
                    "not every known flow was proven present by state tuple immediately before flush; no vacuous success",
                )),
                flush_outcome(env(
                    !p.call_trace()
                        .iter()
                        .any(|s| s == "anchor_evidence:States:complete:false"),
                    "global flush evidence incomplete",
                )),
                flush_outcome(env(
                    known.is_disjoint(&remaining),
                    "known tuples present after global flush; tuple recurrence cannot establish state identity",
                )),
                flush_outcome(ensure(
                    result.is_ok(),
                    "global flush failed; inspect complete adapter capture",
                )),
                flush_outcome(env(
                    !p.call_trace()
                        .iter()
                        .any(|s| s == crate::decode::qualification_trace::OVERFLOW),
                    "Q-FLUSH trace overflow",
                )),
            ])
        },
        |p| {
            flush_outcome((|| {
                let vv_deleted = vv_measurement(out, p);
                // Re-send on the same UDP sockets after deletion to measure tuple reuse.
                // A failed attempt or unsupported dump is retained without changing verdicts.
                let reuse_attempt = udp.send_ten().map_err(|error| error.to_string());
                let vv_reused = (0..3).map(|_| vv_measurement(out, p)).collect::<Vec<_>>();
                let mut reuse = Vec::new();
                if let Some(first) = vv_before.first().and_then(|s| s["tuples"].as_object()) {
                    for (tuple, original) in first {
                        let later = &vv_reused[0]["tuples"][tuple];
                        let absent_after_deletion = (vv_deleted["parsed"] == true)
                            .then(|| vv_deleted["tuples"][tuple].is_null());
                        reuse.push(json!({"tuple":tuple,"before":original,"absent_after_deletion":absent_after_deletion,
                "after_reuse_attempt":later,"tuple_seen_again":(vv_reused[0]["parsed"] == true).then(|| !later.is_null()),
                "id_creatorid_changed":(!later.is_null()).then(|| later != original)}));
                    }
                }
                write_json(
                    out,
                    "flush-vv-identity-measurement.json",
                    &json!({"before":vv_before,
        "before_stability_per_tuple":vv_stability(&vv_before),"adapter_call_attempted":attempted,
            "adapter_result":format!("{result:?}"),"after_deletion":vv_deleted,
        "reuse_attempt":format!("{reuse_attempt:?}"),"reuse_protocol":"udp; same sockets and tuple",
        "after_reuse_samples":vv_reused,"reuse_stability_per_tuple":vv_stability(&vv_reused),
        "tuple_reuse":reuse,"measurement_only":true,"verdict_identity":"directed tuple from -v"}),
                )?;
                // Measurement only, never adapter interface removal. Generate fresh states
                // before each selector, retain both unfiltered listings and raw results.
                super::super::state_measure::selector_measurements(
                    p,
                    |_| {
                        tcp(feth_traffic.listener.try_clone()?, true).map_err(|e| {
                            environment_issue(format!(
                                "fresh bound feth TCP fixture unavailable: {e}"
                            ))
                        })
                    },
                    |p, args, fresh| {
                        let pre = raw(out, p, &["-s", "states", "-v"], &[])?;
                        let id = known_id(&pre, fresh.source, fresh.destination, Some("ALL"))?;
                        if id.is_none() {
                            write_json(
                                out,
                                "floating-state-unproven.json",
                                &json!({"before":pre,"source":fresh.source,"destination":fresh.destination,"selector":args}),
                            )?;
                            return Err(environment_issue(
                                "floating feth state not positively identified before selector measurement",
                            ));
                        }
                        let effect = raw(out, p, args, &[])?;
                        let post = raw(out, p, &["-s", "states", "-v"], &[])?;
                        write_json(
                            out,
                            &format!("{}.json", super::unique("floating-state-selector")),
                            &json!({"known_feth_tuple":id,"before":pre,"measurement":effect,"after":post,"measurement_only":true}),
                        )?;
                        Ok(())
                    },
                )?;
                env(
                    !p.call_trace()
                        .iter()
                        .any(|s| s == crate::decode::qualification_trace::OVERFLOW),
                    "Q-FLUSH trace overflow during selector measurement",
                )
            })())
        },
    );
    let _ = keep_alive;
    if outcomes.main.status == super::super::flush_check::Status::Ok {
        outcomes.main.detail = "global flush completed; each of four positively identified known tuples absent in complete post-call inventory; tuple measurement only; foreign states cannot be restored".into();
    }
    Ok(outcomes)
}
