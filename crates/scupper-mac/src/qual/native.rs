use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    CaseResult, Evidence, Manifest, Verdict,
    command::{command, unix_seconds},
    guard::{Ack, check_environment, max_arm_seconds, preflight_conditions},
    recovery::{self, Writer},
    redact,
    restore_check::{self, RestoreEffects},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const LABEL: &str = "net.scupper.qual.restore";
// Mutation campaigns have a separate recovery service for each experiment.
fn restore_service(out: &Path) -> String {
    let experiment = out
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .filter(|n| {
            n.starts_with("mutation-") && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    experiment.map_or_else(
        || format!("system/{LABEL}"),
        |name| format!("system/{LABEL}-{name}"),
    )
}
#[path = "base.rs"]
mod base;
#[path = "child.rs"]
mod child;
#[path = "contracts.rs"]
mod contracts;
#[path = "desc_controls_native.rs"]
mod desc_controls;
#[path = "pf.rs"]
mod pf;
#[path = "resources.rs"]
mod resources;
#[path = "ruleset_abi_native.rs"]
mod ruleset_abi;
#[path = "store.rs"]
mod store;
#[path = "tool.rs"]
mod tool;
#[path = "uapi.rs"]
mod uapi;

const TOOL_BUDGET: Duration = Duration::from_secs(8);
const SNAPSHOT_BUDGET: Duration = Duration::from_secs(90);

struct Options {
    action: String,
    out: PathBuf,
    group: String,
    after: u64,
    name: Option<String>,
    disposable: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self> {
        let mut args = args.iter();
        let action = args.next().ok_or("usage: scupper-mac-qual <preflight|arm|run|restore|capture> --out DIR --disposable-runner")?.clone();
        let mut options = Self {
            action,
            out: PathBuf::from("qual-out"),
            group: "smoke".into(),
            after: 18 * 60,
            disposable: false,
            name: None,
        };
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--disposable-runner" => options.disposable = true,
                "--out" => {
                    options.out = PathBuf::from(args.next().ok_or("--out requires a directory")?);
                }
                "--group" => options
                    .group
                    .clone_from(args.next().ok_or("--group requires a value")?),
                "--name" => {
                    options.name = Some(args.next().ok_or("--name requires a probe")?.clone());
                }
                "--after" => {
                    options.after = args.next().ok_or("--after requires seconds")?.parse()?;
                }
                _ => return Err(format!("unknown argument: {arg}").into()),
            }
        }
        if !matches!(
            options.action.as_str(),
            "preflight"
                | "arm"
                | "run"
                | "restore"
                | "capture"
                | "deadman"
                | "probe"
                | "r4-worker"
                | "r4-lock"
                | "r4-tools"
                | "r6-enable"
                | "r6-churn"
        ) {
            return Err("unknown subcommand".into());
        }
        if !matches!(
            options.group.as_str(),
            "smoke"
                | "base"
                | "tool"
                | "child"
                | "store"
                | "pf"
                | "pf-x"
                | "pf-x-stale"
                | "contracts"
                | "probe"
                | "probe-hijack"
        ) || options.after == 0
            || options.after > max_arm_seconds(&options.group)
        {
            return Err(
                "group must be smoke/base/tool/child/store/pf/pf-x/pf-x-stale/probe/probe-hijack/contracts; --after must be 1..1800 seconds (contracts: 1..3360)"
                    .into(),
            );
        }
        if options.action == "probe"
            && !options
                .name
                .as_deref()
                .is_some_and(|name| super::probe::NAMES.contains(&name))
        {
            return Err("probe requires a known --name".into());
        }
        if options.action == "probe"
            && options
                .name
                .as_deref()
                .is_some_and(|name| name.starts_with("dns-default"))
            && options.group != "probe-hijack"
        {
            return Err("dns-default requires --group probe-hijack".into());
        }
        Ok(options)
    }
}

pub(super) fn dispatch(args: &[String]) -> Result<()> {
    let mut options = Options::parse(args)?;
    check_environment(
        &std::env::var("GITHUB_ACTIONS").unwrap_or_default(),
        &std::env::var("RUNNER_ENVIRONMENT").unwrap_or_default(),
        rustix::process::geteuid().is_root(),
        options.disposable,
    )?;
    // Refuse runner-writable code and paths before creating or loading evidence.
    // Stage the harness and probe as root before the first privileged invocation.
    protected_path(&std::env::current_exe()?, false)?;
    protected_path(&probe_path()?, false)?;
    if !options.out.is_absolute() {
        return Err("--out must be an absolute path under a root-owned directory".into());
    }
    let parent = options
        .out
        .parent()
        .ok_or("artifact directory needs a parent")?;
    protected_path(parent, true)?;
    if !options.out.exists() {
        fs::DirBuilder::new().mode(0o700).create(&options.out)?;
    }
    protected_path(&options.out, true)?;
    options.out = options.out.canonicalize()?;
    super::evidence_path::sweep(&options.out)?;
    if options.out.join("preflight.json").exists() {
        let baseline: Snapshot = read_json(&options.out.join("preflight.json"))?;
        if baseline.binary_sha256 != executable_sha256()? {
            return Err("executed harness SHA256 differs from preflight".into());
        }
    }
    match options.action.as_str() {
        "preflight" => preflight(&options.out),
        "arm" => arm(&options),
        "run" | "probe" => {
            require_ack(&options.out)?;
            let own = process_identity(&options.out, std::process::id())?;
            write_json(
                &options.out,
                "writers.json",
                &vec![Writer {
                    pid: own.pid,
                    start: own.start,
                }],
            )?;
            let result = if options.action == "probe" {
                run_probe(&options.out, options.name.as_deref().ok_or("missing name")?)
            } else if options.group == "smoke" {
                run_smoke(&options.out)
            } else if options.group == "tool" {
                tool::run(&options.out)
            } else if options.group == "child" {
                child::run(&options.out)
            } else if options.group == "contracts" {
                contracts::run(&options.out)
            } else if options.group == "store" {
                store::run(&options.out)
            } else if matches!(options.group.as_str(), "pf" | "pf-x" | "pf-x-stale") {
                pf::run(&options.out, &options.group)
            } else if options.group == "base" {
                base::run(&options.out)
            } else {
                run_probes(&options.out, &options.group)
            };
            write_json(&options.out, "writers.json", &Vec::<Writer>::new())?;
            result
        }
        "capture" => {
            require_ack(&options.out)?;
            capture(&options.out).map(|_| ())
        }
        "restore" => restore_checked(&options.out),
        "deadman" => deadman(&options),
        "r4-worker" => tool::worker(&options.out, options.name.as_deref().unwrap_or("hold")),
        "r4-tools" => tool::mutation_tools(&options.out),
        "r6-enable" | "r6-churn" => pf::auxiliary(
            &options.out,
            &options.action,
            options.name.as_deref().unwrap_or(""),
        ),
        "r4-lock" => {
            require_ack(&options.out)?;
            tool::lock_contender(&options.out)
        }
        _ => Err("unknown subcommand".into()),
    }
}

fn protected_path(path: &Path, directory: bool) -> Result<()> {
    super::evidence_path::protected_path(path, directory)?;
    Ok(())
}

fn probe_path() -> Result<PathBuf> {
    Ok(std::env::current_exe()?
        .parent()
        .ok_or("executable needs a parent")?
        .join("abi-probe"))
}

fn executable_sha256() -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(fs::read(std::env::current_exe()?)?)
    ))
}

fn monotonic_seconds() -> Result<u64> {
    Ok(
        rustix::time::clock_gettime(rustix::time::ClockId::Monotonic)
            .tv_sec
            .try_into()?,
    )
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct EnvironmentIssue(String);

fn environment_issue(error: impl std::fmt::Display) -> Box<dyn Error> {
    Box::new(EnvironmentIssue(error.to_string()))
}

fn clean_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact(text),
        Value::Array(values) => values.iter_mut().for_each(clean_value),
        Value::Object(values) => values.values_mut().for_each(clean_value),
        _ => (),
    }
}

fn write_json(out: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let mut value = serde_json::to_value(value)?;
    clean_value(&mut value);
    let path = out.join(name);
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(&serde_json::to_vec_pretty(&value)?)?;
    fs::rename(temp, path)?;
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    protected_path(path, false)?;
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn unique(prefix: &str) -> String {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    format!(
        "{prefix}-{}-{}-{}",
        unix_seconds(),
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn invoke_before(program: &str, args: &[&str], deadline: Instant) -> Evidence {
    command(
        program,
        args,
        None,
        TOOL_BUDGET.min(deadline.saturating_duration_since(Instant::now())),
    )
}

fn invoke(program: &str, args: &[&str]) -> Evidence {
    command(program, args, None, TOOL_BUDGET)
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    at: u64,
    image: BTreeMap<String, String>,
    binary_sha256: String,
    observations: BTreeMap<String, Evidence>,
    inconclusive: Vec<String>,
}

fn snapshot(out: &Path, phase: &str, deadline: Instant) -> Result<Snapshot> {
    let mut observations = BTreeMap::new();
    for (name, program, args) in [
        ("pf-info", "/sbin/pfctl", vec!["-s", "info"]),
        ("pf-references", "/sbin/pfctl", vec!["-s", "References"]),
        ("pf-rules", "/sbin/pfctl", vec!["-sr"]),
        ("pf-anchors", "/sbin/pfctl", vec!["-vv", "-sA"]),
        (
            "pf-apple-anchors",
            "/sbin/pfctl",
            vec!["-a", "com.apple", "-s", "Anchors"],
        ),
        ("pf-nat", "/sbin/pfctl", vec!["-s", "nat"]),
        ("routes", "/usr/sbin/netstat", vec!["-rn"]),
        ("interfaces", "/sbin/ifconfig", vec!["-a"]),
        (
            "osversion",
            "/usr/sbin/sysctl",
            vec!["-n", "kern.osversion"],
        ),
        ("kernel-uuid", "/usr/sbin/sysctl", vec!["-n", "kern.uuid"]),
        ("machine", "/usr/sbin/sysctl", vec!["-n", "hw.machine"]),
        (
            "translated",
            "/usr/sbin/sysctl",
            vec!["-n", "sysctl.proc_translated"],
        ),
        ("sdk", "/usr/bin/xcrun", vec!["--show-sdk-version"]),
        (
            "tool-sha256",
            "/usr/bin/shasum",
            vec![
                "-a",
                "256",
                "/sbin/pfctl",
                "/usr/sbin/scutil",
                "/sbin/route",
                "/sbin/ifconfig",
            ],
        ),
    ] {
        let evidence = invoke_before(program, &args, deadline);
        write_json(out, &format!("{phase}-{name}.json"), &evidence)?;
        observations.insert(name.into(), evidence);
    }
    let binary = std::env::current_exe()?;
    observations.insert(
        "binary-arch".into(),
        invoke_before(
            "/usr/bin/lipo",
            &["-archs", binary.to_str().ok_or("non-UTF8 executable path")?],
            deadline,
        ),
    );
    observations.insert(
        "scutil-keys".into(),
        command(
            "/usr/sbin/scutil",
            &[],
            Some("list\nquit\n"),
            TOOL_BUDGET.min(deadline.saturating_duration_since(Instant::now())),
        ),
    );
    for name in ["binary-arch", "scutil-keys"] {
        write_json(out, &format!("{phase}-{name}.json"), &observations[name])?;
    }
    let inconclusive = preflight_conditions(&observations, cfg!(target_arch = "aarch64"));
    let image = [
        "ImageOS",
        "ImageVersion",
        "RUNNER_NAME",
        "GITHUB_RUN_ID",
        "GITHUB_SHA",
    ]
    .into_iter()
    .map(|key| (key.into(), std::env::var(key).unwrap_or_default()))
    .collect();
    Ok(Snapshot {
        at: unix_seconds(),
        image,
        binary_sha256: executable_sha256()?,
        observations,
        inconclusive,
    })
}

fn preflight(out: &Path) -> Result<()> {
    if out.join("preflight.json").exists() {
        return Err(
            "preflight already exists; use a new artifact directory for a new campaign".into(),
        );
    }
    let snapshot = snapshot(out, "preflight", Instant::now() + SNAPSHOT_BUDGET)?;
    write_json(out, "preflight.json", &snapshot)?;
    write_json(out, "writers.json", &Vec::<Writer>::new())?;
    write_json(out, "manifest.json", &Manifest::bundled()?)?;
    if !snapshot.inconclusive.is_empty() {
        eprintln!(
            "inconclusive preflight: {}",
            snapshot.inconclusive.join("; ")
        );
    }
    Ok(())
}

#[derive(Deserialize)]
struct ProcessIdentity {
    pid: u32,
    ppid: u32,
    pgid: u32,
    start: String,
    status: u32,
}

fn lookup_identity(out: &Path, pid: u32) -> Result<Option<ProcessIdentity>> {
    lookup_identity_before(out, pid, Instant::now() + TOOL_BUDGET)
}

fn lookup_identity_before(
    out: &Path,
    pid: u32,
    deadline: Instant,
) -> Result<Option<ProcessIdentity>> {
    let probe = probe_path()?;
    let evidence = invoke_before(
        probe.to_str().ok_or("non-UTF8 probe path")?,
        &["--process-identity", &pid.to_string()],
        deadline,
    );
    // Preserve each lookup, including failed or short kernel reads.
    write_json(
        out,
        &format!("{}.json", unique(&format!("identity-{pid}"))),
        &evidence,
    )?;
    if evidence.exit_code == Some(3)
        && !evidence.timed_out
        && !evidence.truncated
        && serde_json::from_str::<Value>(&evidence.stdout).is_ok_and(|error| {
            error["error"].as_i64() == Some(i64::from(rustix::io::Errno::SRCH.raw_os_error()))
        })
    {
        return Ok(None);
    }
    if !evidence.complete() {
        let listing = invoke_before("/bin/ps", &["-axo", "pid="], deadline);
        write_json(
            out,
            &format!("{}.json", unique("identity-process-list")),
            &listing,
        )?;
        if recovery::process_absent(pid, &listing) {
            return Ok(None);
        }
        return Err(format!(
            "cannot establish microsecond process identity for pid {pid}; see identity evidence"
        )
        .into());
    }
    let identity: ProcessIdentity = serde_json::from_str(&evidence.stdout)?;
    if identity.pid != pid || identity.start.is_empty() {
        return Err("process identity probe returned a mismatched or empty identity".into());
    }
    Ok(Some(identity))
}

fn process_identity(out: &Path, pid: u32) -> Result<ProcessIdentity> {
    lookup_identity(out, pid)?.ok_or_else(|| format!("process {pid} is absent").into())
}

fn require_ack(out: &Path) -> Result<Ack> {
    let ack: Ack = read_json(&out.join("ack.json"))
        .map_err(|error| format!("fresh dead-man acknowledgement required: {error}"))?;
    let boot = scupper_darwin::sysctl_string("kern.bootsessionuuid")?;
    if !ack.fresh(monotonic_seconds()?, &boot) || process_identity(out, ack.pid)?.start != ack.start
    {
        return Err(
            "dead-man acknowledgement is stale, expired or has a different process/boot identity"
                .into(),
        );
    }
    if process_identity(out, std::process::id())?.pgid == ack.pgid {
        return Err("dead-man shares the controller process group".into());
    }
    let job = invoke("/bin/launchctl", &["print", &restore_service(out)]);
    write_json(out, "deadman-status.json", &job)?;
    if !job.complete()
        || !job
            .stdout
            .lines()
            .any(|line| line.trim() == format!("pid = {}", ack.pid))
    {
        return Err("acknowledged dead-man pid is not the running launchd service".into());
    }
    Ok(ack)
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn arm(options: &Options) -> Result<()> {
    let _: Snapshot = read_json(&options.out.join("preflight.json"))?;
    if options.out.join("ack.json").exists() {
        return Err("dead-man already armed; use a fresh campaign directory".into());
    }
    let exe = xml(std::env::current_exe()?
        .to_str()
        .ok_or("non-UTF8 executable path")?);
    let out = xml(options.out.to_str().ok_or("non-UTF8 artifact path")?);
    let service = restore_service(&options.out);
    let label = service
        .strip_prefix("system/")
        .ok_or("restore service domain")?;
    // launchd starts the worker independently of the controller's process group.
    // RunAtLoad, no KeepAlive: a successful restore must not restart it.
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>deadman</string><string>--group</string><string>{group}</string><string>--after</string><string>{after}</string><string>--out</string><string>{out}</string><string>--disposable-runner</string></array>
<key>RunAtLoad</key><true/>
<key>AbandonProcessGroup</key><false/>
<key>EnvironmentVariables</key><dict><key>GITHUB_ACTIONS</key><string>true</string><key>RUNNER_ENVIRONMENT</key><string>github-hosted</string></dict>
<key>StandardOutPath</key><string>{out}/deadman.stdout.log</string>
<key>StandardErrorPath</key><string>{out}/deadman.stderr.log</string>
</dict></plist>
"#,
        after = options.after,
        group = xml(&options.group)
    );
    let path = options.out.join("restore.plist");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(plist.as_bytes())?;
    rustix::fs::chown(
        &path,
        Some(rustix::fs::Uid::ROOT),
        Some(rustix::fs::Gid::ROOT),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    protected_path(&path, false)?;
    let bootstrap = invoke(
        "/bin/launchctl",
        &[
            "bootstrap",
            "system",
            path.to_str().ok_or("non-UTF8 plist path")?,
        ],
    );
    write_json(&options.out, "deadman-bootstrap.json", &bootstrap)?;
    if !bootstrap.complete() {
        arm_diagnostics(&options.out)?;
        return Err(
            "launchctl bootstrap failed; see deadman-bootstrap.json and deadman diagnostics".into(),
        );
    }
    let wait = Instant::now();
    let mut last_status = None;
    let armed = (|| -> Result<()> {
        while wait.elapsed() < Duration::from_secs(10) {
            if options.out.join("ack.json").exists() {
                require_ack(&options.out)?;
                return Ok(());
            }
            let status = invoke_before(
                "/bin/launchctl",
                &["print", &service],
                wait + Duration::from_secs(10),
            );
            let exited = super::guard::job_exited(&status);
            last_status = Some(status);
            if exited {
                arm_diagnostics(&options.out)?;
                return Err("dead-man exited before acknowledgement; see deadman-failed-status.json and worker logs".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
        arm_diagnostics(&options.out)?;
        Err("launchd dead-man did not acknowledge within 10 seconds; see worker logs and bootstrap evidence".into())
    })();
    if let Some(status) = last_status
        && let Err(write_error) = write_json(&options.out, "deadman-arm-status.json", &status)
    {
        return match armed {
            Ok(()) => Err(write_error),
            Err(arm_error) => Err(format!(
                "{arm_error}; failed to write deadman-arm-status.json: {write_error}"
            )
            .into()),
        };
    }
    armed
}

fn arm_diagnostics(out: &Path) -> Result<()> {
    write_json(
        out,
        "deadman-failed-status.json",
        &invoke("/bin/launchctl", &["print", &restore_service(out)]),
    )?;
    let plist = out.join("restore.plist");
    write_json(
        out,
        "deadman-plist-lint.json",
        &invoke(
            "/usr/bin/plutil",
            &["-lint", plist.to_str().ok_or("non-UTF8 plist path")?],
        ),
    )?;
    write_json(
        out,
        "deadman-launchd-log.json",
        &invoke(
            "/usr/bin/log",
            &[
                "show",
                "--style",
                "compact",
                "--last",
                "2m",
                "--predicate",
                r#"process == "launchd" AND eventMessage CONTAINS "net.scupper.qual.restore""#,
            ],
        ),
    )
}

fn deadman(options: &Options) -> Result<()> {
    let identity = process_identity(&options.out, std::process::id())?;
    if identity.ppid != 1 || identity.pgid != identity.pid {
        return Err("dead-man must be a launchd child and process group leader".into());
    }
    let armed_at = unix_seconds();
    let armed_monotonic = monotonic_seconds()?;
    let ack = Ack {
        group: options.group.clone(),
        pid: std::process::id(),
        start: identity.start,
        pgid: identity.pgid,
        ppid: identity.ppid,
        armed_at,
        armed_monotonic,
        fire_monotonic: armed_monotonic + options.after,
        fire_at: armed_at + options.after,
        boot_session: scupper_darwin::sysctl_string("kern.bootsessionuuid")?,
    };
    // Acknowledgement is written by the running launchd worker, never by arm.
    write_json(&options.out, "ack.json", &ack)?;
    let deadline = Instant::now() + Duration::from_secs(options.after);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    restore_checked(&options.out)
}

fn stop_writers(out: &Path, deadline: Instant) -> Result<Vec<Evidence>> {
    let mut stopped = Vec::new();
    let failures = recovery::run_steps(
        ["controllers", "probes", "jobs", "groups", "workers"],
        |step| -> Result<()> {
            match step {
                "controllers" => stopped.extend(stop_writer_list(
                    out,
                    read_json(&out.join("writers.json"))?,
                    deadline,
                )?),
                "probes" => stopped.extend(stop_writer_list(
                    out,
                    resources::writers(out, true)?,
                    deadline,
                )?),
                "jobs" => tool::stop_jobs(out, deadline)?,
                "groups" => pf::stop_groups(out, deadline)?,
                _ => stopped.extend(stop_writer_list(
                    out,
                    resources::writers(out, false)?,
                    deadline,
                )?),
            }
            Ok(())
        },
    );
    write_json(
        out,
        &format!("{}.json", unique("writer-stop-failures")),
        &failures,
    )?;
    if !failures.is_empty() {
        return Err(format!("writer stop failures: {failures:?}").into());
    }
    Ok(stopped)
}

fn stop_writer_list(
    out: &Path,
    mut writers: Vec<Writer>,
    deadline: Instant,
) -> Result<Vec<Evidence>> {
    writers.sort_by_key(|writer| writer.pid);
    writers.dedup_by(|a, b| a.pid == b.pid && a.start == b.start);
    let mut stopped = Vec::new();
    let failures = recovery::run_steps(writers, |writer| -> Result<()> {
        // An in-process smoke restore excludes its own controller. An external
        // restore/dead-man stops that controller before inspecting post-state.
        if writer.pid == std::process::id() || resources::writer_completed(out, &writer)? {
            return Ok(());
        }
        let Some(identity) = lookup_identity_before(out, writer.pid, deadline)? else {
            resources::complete_writer(out, writer, deadline)?;
            return Ok(());
        };
        if identity.start != writer.start || identity.status == 5 {
            resources::complete_writer(out, writer, deadline)?;
            return Ok(());
        }
        let kill = invoke_before("/bin/kill", &["-KILL", &writer.pid.to_string()], deadline);
        let complete = kill.complete();
        stopped.push(kill);
        write_json(out, "writer-stop.json", &stopped)?;
        let wait = Instant::now();
        loop {
            if lookup_identity_before(out, writer.pid, deadline)?
                .is_none_or(|live| live.start != writer.start || live.status == 5)
            {
                break;
            }
            if wait.elapsed() >= Duration::from_secs(2) || Instant::now() >= deadline {
                return Err(
                    "matching harness writer survived stop deadline; see writer-stop.json".into(),
                );
            }
            if !complete {
                return Err(
                    "failed to stop a matching harness writer; see writer-stop.json".into(),
                );
            }
            thread::sleep(Duration::from_millis(20));
        }
        resources::complete_writer(out, writer, deadline)?;
        Ok(())
    });
    if !failures.is_empty() {
        return Err(format!("writer list stop failures: {failures:?}").into());
    }
    Ok(stopped)
}

#[derive(Serialize, Deserialize)]
struct Restore {
    already_restored: bool,
    network_mutations: Vec<String>,
    writer_stop_evidence: Vec<Evidence>,
    changed_observations: Vec<String>,
    os_drift: Vec<String>,
    post_state: Snapshot,
    violations: Vec<String>,
    #[serde(default)]
    inconclusive: Vec<String>,
}

fn probe_scopes(out: &Path) -> Result<Vec<(&'static str, PathBuf)>> {
    let mut scopes = Vec::new();
    for name in super::probe::NAMES {
        let scope = out.join(format!("scope-{name}"));
        if scope.join("preflight.json").exists() {
            protected_path(&scope, true)?;
            scopes.push((name, scope));
        }
    }
    Ok(scopes)
}

#[allow(clippy::too_many_lines)] // Preserve stop, post-state read and completion-fence ordering together.
fn restore(out: &Path, deadline: Instant) -> Result<Restore> {
    let restore_start = Instant::now();
    let restore_budget_ms = deadline
        .saturating_duration_since(restore_start)
        .as_millis();
    let before: Snapshot = read_json(&out.join("preflight.json"))?;
    let mut actions = Vec::new();
    let mut violations = Vec::new();
    let mut inconclusive = Vec::new();
    let mut stopped = Vec::new();
    let scopes = probe_scopes(out)?;
    let mut journaled_keys = Vec::new();
    for directory in scopes
        .iter()
        .map(|(_, scope)| scope.as_path())
        .chain(std::iter::once(out))
    {
        let declaration = directory.join("inline-multiline-declared-restore-failure.json");
        if declaration.exists() {
            match read_json::<Value>(&declaration) {
                Ok(record) => violations.push(format!(
                    "{}: declared restore failure: {record}",
                    directory.display()
                )),
                Err(error) => violations.push(format!(
                    "{}: declared restore failure evidence unreadable: {error}",
                    directory.display()
                )),
            }
        }
        match resources::journaled_keys(directory) {
            Ok(keys) => journaled_keys.extend(keys),
            Err(error) => violations.push(format!("key journal inventory: {error}")),
        }
    }
    let has_pending = scopes
        .iter()
        .map(|(_, scope)| scope.as_path())
        .chain(std::iter::once(out))
        .any(|directory| match resources::remaining(directory) {
            Ok(count) => count > 0,
            Err(error) => {
                violations.push(format!("pending resource inventory: {error}"));
                true
            }
        });
    // Keep the recovery lock through the post-state capture. Completion records
    // can skip cleanup, but can never skip the snapshot/preflight comparison.
    let mut lock = None;
    let (cleanup, post) = recovery::recover_then_snapshot(
        has_pending,
        || -> Result<()> {
            match stop_writers(out, deadline) {
                Ok(evidence) => stopped.extend(evidence),
                Err(error) => violations.push(format!("campaign: stop writers: {error}")),
            }
            match resources::restore_lock(out, deadline) {
                Ok(held) => lock = Some(held),
                Err(error) => {
                    violations.push(format!("campaign: restore lock: {error}"));
                    return Ok(());
                }
            }
            // Stop every scoped writer before any network cleanup. Closing exec
            // gates prevents an uncommitted child from becoming a late writer.
            for (name, scope) in &scopes {
                match stop_writers(scope, deadline) {
                    Ok(evidence) => stopped.extend(evidence),
                    Err(error) => violations.push(format!("{name}: stop writers: {error}")),
                }
            }
            // Visit all independent journals even if another scope fails.
            for (name, scope) in scopes
                .iter()
                .map(|(name, scope)| (*name, scope.as_path()))
                .chain(std::iter::once(("campaign", out)))
            {
                let _scope_lock = if scope == out {
                    None
                } else {
                    match resources::restore_lock(scope, deadline) {
                        Ok(lock) => Some(lock),
                        Err(error) => {
                            violations.push(format!("{name}: restore lock: {error}"));
                            continue;
                        }
                    }
                };
                match resources::undo(scope, &before, deadline, scope == out, || {
                    for directory in scopes
                        .iter()
                        .map(|(_, scope)| scope.as_path())
                        .chain(std::iter::once(out))
                    {
                        if !resources::quiescent(directory, deadline)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }) {
                    Ok((undo, problems)) => {
                        actions.extend(undo);
                        for problem in problems {
                            if let Some(reason) = problem.strip_prefix("inconclusive: ") {
                                inconclusive.push(format!("{name}: {reason}"));
                            } else {
                                violations.push(format!("{name}: {problem}"));
                            }
                        }
                    }
                    Err(error) => violations.push(format!("{name}: restore: {error}")),
                }
            }
            Ok(())
        },
        || snapshot(out, &unique("post"), deadline),
    );
    let cleanup_and_snapshot_ms = restore_start.elapsed().as_millis();
    let verification_start = Instant::now();
    let snapshot_quiescent = recovery::snapshot_can_complete(cleanup.as_ref())
        && violations.is_empty()
        && inconclusive.is_empty();
    if let Some(Err(error)) = cleanup {
        violations.push(format!("restore: {error}"));
    }
    let post = post?;
    let mut empty_anchor_names = Vec::new();
    let mut incomplete_anchor_names = Vec::new();
    let mut verification_anchors_read = 0;
    let mut verification_anchors_not_reached = 0;
    let mut verification_reads_not_started = 0;
    for directory in scopes
        .iter()
        .map(|(_, scope)| scope.as_path())
        .chain(std::iter::once(out))
    {
        match resources::restored_anchor_names(directory, &before, deadline) {
            Ok(reads) => {
                verification_anchors_read += reads.verification.anchors_read.len();
                verification_anchors_not_reached += reads.verification.anchors_not_reached.len();
                verification_reads_not_started += reads.verification.reads_not_started;
                if let Err(error) = resources::complete_from_snapshot(
                    directory,
                    &post,
                    deadline,
                    snapshot_quiescent,
                    &reads.empty_names,
                ) {
                    violations.push(format!("record completion: {error}"));
                }
                empty_anchor_names.extend(reads.empty_names);
                incomplete_anchor_names.extend(reads.incomplete_names);
                violations.extend(reads.violations);
                inconclusive.extend(reads.inconclusive);
            }
            Err(error) => {
                inconclusive.push(format!("post-state anchor inventory incomplete: {error}"));
            }
        }
    }
    let changed = restore_check::state_changes_with_incomplete(
        &before.observations,
        &post.observations,
        &journaled_keys,
        &empty_anchor_names,
        &incomplete_anchor_names,
    );
    violations.extend(changed.violations.iter().cloned());
    let result = Restore {
        already_restored: out.join("restored.json").exists(),
        network_mutations: actions,
        writer_stop_evidence: stopped,
        changed_observations: changed.violations,
        os_drift: changed.os_drift,
        post_state: post,
        violations,
        inconclusive,
    };
    write_json(out, &format!("{}.json", unique("restore")), &result)?;
    write_json(out, "restored.json", &result)?;
    write_json(
        out,
        &format!("{}.json", unique("restore-timing")),
        &json!({
            "phase_durations_ms":{"restore":restore_start.elapsed().as_millis(),
                "cleanup_and_snapshot":cleanup_and_snapshot_ms,
                "verification":verification_start.elapsed().as_millis()},
            "verification_anchors_read":verification_anchors_read,
            "verification_anchors_not_reached":verification_anchors_not_reached,
            "verification_reads_not_started":verification_reads_not_started,
            "budget_ms":restore_budget_ms,
            "remaining_ms":deadline.saturating_duration_since(Instant::now()).as_millis()
        }),
    )?;
    Ok(result)
}

fn save_case(out: &Path, result: &CaseResult) -> Result<()> {
    write_json(out, &format!("{}.json", result.case), result)?;
    println!("{}", super::progress::line(result));
    eprintln!(
        "{}: {:?}: {}",
        result.case,
        result.verdict,
        redact(&result.detail)
    );
    Ok(())
}

fn capture(out: &Path) -> Result<CaseResult> {
    let snapshot = snapshot(
        out,
        &unique("capture"),
        Instant::now() + Duration::from_secs(60),
    )?;
    let verdict = if snapshot.inconclusive.is_empty() {
        Verdict::AssumptionHolds
    } else {
        Verdict::Inconclusive
    };
    write_json(out, "capture.json", &snapshot)?;
    let result = CaseResult {
        elapsed_ms: None,
        case: "Q-CAPTURE".into(),
        binary_sha256: snapshot.binary_sha256,
        verdict,
        iterations: 1,
        detail: if snapshot.inconclusive.is_empty() {
            "raw inventory and available system-tool SHA256 evidence captured".into()
        } else {
            snapshot.inconclusive.join("; ")
        },
        evidence: snapshot.observations.into_values().collect(),
    };
    save_case(out, &result)?;
    Ok(result)
}

fn valid_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn run_smoke(out: &Path) -> Result<()> {
    let manifest = Manifest::bundled()?;
    if !manifest.budgets_fit() {
        return Err("manifest exceeds harness budget".into());
    }
    let baseline: Snapshot = read_json(&out.join("preflight.json"))?;
    let started = Instant::now();
    let mut result = CaseResult { elapsed_ms: None,
        case: "Q-SMOKE".into(), binary_sha256: executable_sha256()?, verdict: Verdict::AssumptionHolds, iterations: 0,
        detail: "ABI layout evidence, guard refusal, independent dead-man ack, restore actions/available static observations unchanged and 1000 stable boot UUID reads; no native assumptions promoted".into(),
        evidence: Vec::new(),
    };
    let smoke = smoke_checks(out, &mut result, started);
    if let Err(error) = smoke {
        result.verdict = if error.is::<EnvironmentIssue>() {
            Verdict::Inconclusive
        } else {
            Verdict::ContractViolation
        };
        result.detail = error.to_string();
    } else if !baseline.inconclusive.is_empty() {
        result.verdict = Verdict::Inconclusive;
        result.detail = baseline.inconclusive.join("; ");
    }
    save_case(out, &result)?;
    let captured = capture(out)?;
    write_json(out, "verdicts.json", &json!([&result, &captured]))?;
    if result.verdict == Verdict::ContractViolation {
        return Err("Q-SMOKE contract violation; see case evidence".into());
    }
    Ok(())
}

fn smoke_checks(out: &Path, result: &mut CaseResult, started: Instant) -> Result<()> {
    let probe = probe_path()?;
    let abi = invoke(probe.to_str().ok_or("non-UTF8 probe path")?, &[]);
    let complete = abi.complete();
    let parsed = serde_json::from_str::<Value>(&abi.stdout);
    result.evidence.push(abi);
    if !complete {
        return Err(environment_issue(
            "SDK ABI probe failed; see command evidence",
        ));
    }
    let abi = parsed?;
    for name in [
        "kinfo_proc",
        "proc_bsdinfo",
        "proc_fdinfo",
        "socket_fdinfo",
        "rt_msghdr2",
        "kern_ctl_info",
        "vnode_info_path",
    ] {
        if abi[name]["size"].as_u64().is_none_or(|size| size == 0)
            || !abi[name]["fields"].is_object()
        {
            return Err(format!("ABI probe missing size/fields for {name}").into());
        }
    }
    compare_process_layout(&abi)?;
    write_json(out, "abi.json", &abi)?;
    let exe = std::env::current_exe()?;
    let refused = invoke(
        exe.to_str().ok_or("non-UTF8 executable path")?,
        &[
            "preflight",
            "--out",
            out.to_str().ok_or("non-UTF8 artifact path")?,
        ],
    );
    let guard_works = refused.exit_code == Some(1)
        && refused.stderr.contains("--disposable-runner")
        && !refused.timed_out
        && !refused.truncated;
    result.evidence.push(refused);
    if !guard_works {
        return Err(
            "missing --disposable-runner did not produce the required guard refusal".into(),
        );
    }
    let ack = require_ack(out).map_err(environment_issue)?;
    write_json(out, "smoke-ack.json", &ack)?;
    let deadline = started + Duration::from_secs(180);
    let first = restore(out, deadline)?;
    write_json(out, "smoke-restore-first.json", &first)?;
    let second = restore(out, deadline)?;
    write_json(out, "smoke-restore-second.json", &second)?;
    let comparison = restore_check::compare(
        &RestoreEffects {
            already_restored: first.already_restored,
            network_mutations: &first.network_mutations,
            writer_stop_count: first.writer_stop_evidence.len(),
            observations: &first.post_state.observations,
        },
        &RestoreEffects {
            already_restored: second.already_restored,
            network_mutations: &second.network_mutations,
            writer_stop_count: second.writer_stop_evidence.len(),
            observations: &second.post_state.observations,
        },
    );
    write_json(out, "smoke-restore-comparison.json", &comparison)?;
    if !comparison.violations.is_empty() {
        return Err(format!(
            "restore idempotence contract violation: {}; see smoke-restore-comparison.json",
            comparison.violations.join("; ")
        )
        .into());
    }
    // Optional inventory failures stay diagnostic. Incomplete pf observations
    // prevent an idempotence verdict even when they do not gate preflight.
    if comparison
        .unavailable_observations
        .iter()
        .any(|name| name.starts_with("pf-"))
    {
        result.verdict = Verdict::Inconclusive;
        result.detail = format!(
            "restore comparison incomplete: {:?}; see smoke-restore-comparison.json",
            comparison.unavailable_observations
        );
    }
    if !first.post_state.inconclusive.is_empty() || !second.post_state.inconclusive.is_empty() {
        result.verdict = Verdict::Inconclusive;
        result.detail = format!(
            "restore observation incomplete: first={:?}; second={:?}",
            first.post_state.inconclusive, second.post_state.inconclusive
        );
    }
    boot_reads(out, result, started)
}

fn compare_process_layout(abi: &Value) -> Result<()> {
    if abi["P_TRANSLATED"].as_i64() != Some(i64::from(scupper_darwin::P_TRANSLATED))
        || abi["kinfo_proc"]["fields"]["kp_proc.p_flag"].as_u64() != Some(32)
    {
        return Err("P_TRANSLATED/flags ABI mismatch".into());
    }

    super::base_check::compare_process_layout(
        abi,
        &scupper_darwin::KINFO_PROC_FIELDS,
        scupper_darwin::KINFO_PROC_SIZE,
        scupper_darwin::MAXCOMLEN,
    )
    .map_err(Into::<Box<dyn Error>>::into)?;
    if abi["proc_bsdinfo"]["size"].as_u64() != Some(136)
        || abi["proc_bsdinfo"]["fields"]["pbi_uid"].as_u64() != Some(20)
        || abi["proc_bsdinfo"]["fields"]["pbi_pid"].as_u64() != Some(12)
    {
        return Err("census uid ABI mismatch".into());
    }
    if abi["proc_uniqidentifierinfo"]["size"].as_u64()
        != Some(scupper_darwin::IDENTIFIER_SIZE as u64)
    {
        return Err("identifier ABI size mismatch".into());
    }
    for ((field, offset), (decoded_field, decoded_offset)) in scupper_darwin::IDENTIFIER_FIELDS
        .iter()
        .zip(crate::decode::image::IDENTIFIER_FIELDS)
    {
        if *field != decoded_field
            || *offset != decoded_offset
            || abi["proc_uniqidentifierinfo"]["fields"][field].as_u64() != Some(*offset as u64)
        {
            return Err("identifier ABI offset mismatch".into());
        }
    }
    Ok(())
}

fn boot_reads(out: &Path, result: &mut CaseResult, started: Instant) -> Result<()> {
    let boot = scupper_darwin::sysctl_string("kern.bootsessionuuid").map_err(environment_issue)?;
    if !valid_uuid(&boot) {
        return Err("kern.bootsessionuuid is not a valid UUID".into());
    }
    let mut reads = Vec::with_capacity(1000);
    let mut journal = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(out.join("boot-reads.jsonl"))?;
    for iteration in 0..1000 {
        if started.elapsed() >= Duration::from_secs(180) {
            return Err(environment_issue(
                "Q-SMOKE exceeded its three-minute case deadline",
            ));
        }
        writeln!(
            journal,
            "{}",
            json!({"iteration": iteration, "event": "started", "elapsed_ms": started.elapsed().as_millis()})
        )?;
        let value = scupper_darwin::sysctl_string("kern.bootsessionuuid");
        let observation = json!({"iteration": iteration, "elapsed_ms": started.elapsed().as_millis(), "result": value.as_ref().map(String::as_str).map_err(ToString::to_string)});
        writeln!(journal, "{observation}")?;
        reads.push(observation);
        if value.map_err(environment_issue)? != boot {
            return Err("boot-session UUID changed within the smoke case".into());
        }
        result.iterations += 1;
    }
    write_json(out, "boot-reads.json", &reads)?;
    write_json(
        out,
        "sysctl-strings.json",
        &json!({
            "kern.bootsessionuuid": boot,
            "kern.osversion": scupper_darwin::sysctl_string("kern.osversion").map_err(|error| error.to_string()),
            "kern.uuid": scupper_darwin::sysctl_string("kern.uuid").map_err(|error| error.to_string()),
            "hw.machine": scupper_darwin::sysctl_string("hw.machine").map_err(|error| error.to_string()),
            // This OID is an integer, not a string: its raw command result (and
            // expected ENOENT on native arm64) lives in preflight/capture.
            "sysctl.proc_translated": "see preflight.json and capture.json"
        }),
    )?;
    Ok(())
}

fn restore_checked(out: &Path) -> Result<()> {
    let started = Instant::now();
    let result = restore(out, final_restore_deadline(out)?)?;
    let prior = out.join("Q-RESTORE.json");
    let earlier_violation =
        prior.exists() && read_json::<CaseResult>(&prior)?.verdict == Verdict::ContractViolation;
    let violation = !result.violations.is_empty() || earlier_violation;
    save_case(
        out,
        &CaseResult {
            elapsed_ms: Some(started.elapsed().as_millis()),
            case: "Q-RESTORE".into(),
            binary_sha256: executable_sha256()?,
            verdict: if violation {
                Verdict::ContractViolation
            } else if !result.inconclusive.is_empty() {
                Verdict::Inconclusive
            } else {
                Verdict::AssumptionHolds
            },
            iterations: 1,
            detail: recovery::restore_detail(
                earlier_violation,
                &result.violations,
                &result.inconclusive,
            ),
            evidence: Vec::new(),
        },
    )?;
    if violation {
        return Err("restore post-state contract violation; see Q-RESTORE.json".into());
    }
    if !result.inconclusive.is_empty() {
        return Err(environment_issue(
            "restore inconclusive; unresolved resources retained, see Q-RESTORE.json",
        ));
    }
    Ok(())
}

fn run_probes(out: &Path, group: &str) -> Result<()> {
    let manifest = Manifest::bundled()?;
    if !manifest.budgets_fit() {
        return Err("manifest exceeds harness budget".into());
    }
    let failures = super::probe::run_all(
        super::probe::NAMES
            .into_iter()
            .filter(|name| name.starts_with("dns-default") == (group == "probe-hijack")),
        |name| run_probe(out, name),
        || probe_restore_checks(out, "final", final_restore_deadline(out)?),
    );
    write_json(out, "probe-cell-failures.json", &failures)?;
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("probe cell failures: {}", failures.join("; ")).into())
    }
}

fn final_restore_deadline(out: &Path) -> Result<Instant> {
    let mut remaining = resources::remaining(out)?;
    let mut anchors = std::collections::BTreeSet::new();
    for directory in probe_scopes(out)?
        .into_iter()
        .map(|(_, scope)| scope)
        .chain(std::iter::once(out.to_owned()))
    {
        anchors.extend(
            resources::entries(&directory)?
                .into_iter()
                .filter(|e| matches!(e.kind.as_str(), "anchor" | "anchor-target"))
                .map(|e| (directory.clone(), e.path)),
        );
    }
    for (_, scope) in probe_scopes(out)? {
        remaining = remaining.saturating_add(resources::remaining(&scope)?);
    }
    // Two APFS images can each need a 30-second detach and forced retry.
    // Keep the plan's full four-minute recovery margin, including final capture.
    let seconds = if resources::entries(out)?
        .iter()
        .any(|e| matches!(e.kind.as_str(), "r5-tree" | "image"))
    {
        super::model::ORDINARY_FINAL_RESTORE_SECONDS
    } else {
        // A missing or damaged acknowledgement must never prevent recovery.
        let cap = read_json::<Ack>(&out.join("ack.json"))
            .map_or(super::model::MAX_FINAL_RESTORE_SECONDS, |ack| {
                super::model::max_final_restore_seconds(&ack.group)
            });
        recovery::final_restore_seconds(remaining, anchors.len()).min(cap)
    };
    Ok(Instant::now() + Duration::from_secs(seconds))
}

fn run_probe(out: &Path, name: &str) -> Result<()> {
    let started = Instant::now();
    if !super::probe::NAMES.contains(&name) {
        return Err("unknown probe".into());
    }
    let case = format!("Q-PROBE-{}", name.to_ascii_uppercase());
    if out.join(format!("{case}.json")).exists() {
        return Err("probe already recorded; use a fresh evidence directory for a rerun".into());
    }
    let mut result = CaseResult {
        elapsed_ms: None,
        case,
        binary_sha256: executable_sha256()?,
        verdict: Verdict::Inconclusive,
        iterations: 0,
        detail: "prerequisite unavailable".into(),
        evidence: Vec::new(),
    };
    let scope = out.join(format!("scope-{name}"));
    if let Err(error) = measure_probe(out, &scope, name, &mut result) {
        result.verdict = Verdict::ContractViolation;
        result.detail = format!("probe failed: {error}");
    }
    let save_error = save_case(out, &result).err();
    // Restore even when execution, output decoding or classification failed.
    if scope.join("preflight.json").exists() {
        let deadline = started
            + Duration::from_secs(if name.starts_with("dns-default") {
                60
            } else {
                120
            });
        if let Err(error) = probe_restore_checks(&scope, name, deadline) {
            result.verdict = Verdict::ContractViolation;
            result.detail = format!("{}; probe restore failed: {error}", result.detail);
        }
    }
    if let Some(error) = save_error {
        result.verdict = Verdict::ContractViolation;
        result.detail = format!("{}; saving probe evidence failed: {error}", result.detail);
    }
    save_case(out, &result)?;
    if result.verdict == Verdict::ContractViolation {
        return Err(result.detail.into());
    }
    Ok(())
}

fn measure_probe(out: &Path, scope: &Path, name: &str, result: &mut CaseResult) -> Result<()> {
    require_ack(out)?;
    let before: Snapshot = read_json(&out.join("preflight.json"))?;
    let problems = probe_prerequisites(&before);
    if !problems.is_empty() {
        result.detail = problems.join("; ");
        return Ok(());
    }
    let bin = std::env::current_exe()?.with_file_name(format!("probe-{name}"));
    protected_path(&bin, false)?;
    let wg = std::env::current_exe()?.with_file_name("wireguard-go");
    if matches!(name, "proc-identity" | "utun-handoff" | "utun-direct") {
        protected_path(&wg, false)?;
    }
    fs::DirBuilder::new().mode(0o700).create(scope)?;
    write_json(scope, "writers.json", &Vec::<Writer>::new())?;
    write_json(scope, "preflight.json", &before)?;
    write_json(
        out,
        &format!("probe-identity-{name}.json"),
        &json!({
            "name": name, "sha256": format!("{:x}", Sha256::digest(fs::read(&bin)?)),
            "wireguard_sha256": if matches!(name, "proc-identity" | "utun-handoff" | "utun-direct") { Some(format!("{:x}", Sha256::digest(fs::read(&wg)?))) } else { None },
        }),
    )?;
    let args = [
        scope.to_str().ok_or("invalid output path")?,
        wg.to_str().ok_or("invalid wireguard path")?,
    ];
    let count = if matches!(name, "proc-identity" | "utun-handoff" | "utun-direct") {
        2
    } else {
        1
    };
    let evidence = command(
        bin.to_str().ok_or("invalid probe path")?,
        &args[..count],
        None,
        Duration::from_secs(if name.starts_with("dns-default") {
            10
        } else {
            90
        }),
    );
    let classification = classify_probe(out, name, &evidence, result);
    result.evidence.push(evidence);
    classification
}

fn classify_probe(
    out: &Path,
    name: &str,
    evidence: &Evidence,
    result: &mut CaseResult,
) -> Result<()> {
    let parsed = serde_json::from_str::<Value>(&evidence.stdout);
    if name == "utun-direct" {
        if let Ok(value) = &parsed {
            for line in super::probe::direct_lines(value) {
                println!("{line}");
            }
        }
        result.iterations = u32::from(evidence.complete() && parsed.is_ok());
        result.detail = "direct utun measurements; required rows determine the verdict; no assumption promotion".into();
        result.verdict = if evidence.complete() {
            parsed
                .as_ref()
                .ok()
                .and_then(|value| super::probe::direct_verdict(value).ok())
                .unwrap_or(Verdict::Inconclusive)
        } else {
            Verdict::Inconclusive
        };
        return Ok(());
    }
    let pf_violation = matches!(name, "pf-starters" | "pf-eexist")
        && parsed
            .as_ref()
            .is_ok_and(super::probe::pf_contract_violation);
    if evidence.complete() {
        if let Ok(value) = &parsed {
            if let Ok(questions) = super::probe::questions(value) {
                result.verdict = Verdict::Measurement;
                result.iterations = 1;
                result.detail = "raw C capability measurement; no assumption promotion; question verdicts are separate artifacts".into();
                for (id, verdict, iterations) in questions {
                    let verdict = if pf_violation && id == "Q-REFS-readonly" {
                        Verdict::ContractViolation
                    } else {
                        verdict
                    };
                    save_case(
                        out,
                        &CaseResult {
                            elapsed_ms: None,
                            case: id,
                            binary_sha256: executable_sha256()?,
                            verdict,
                            iterations,
                            detail: format!(
                                "bounded hypothesis tested by {name}; see {}.json for raw observations; does not qualify a build",
                                result.case
                            ),
                            evidence: Vec::new(),
                        },
                    )?;
                }
                if name == "pf-starters" {
                    let (verdict, iterations) = super::probe::pf_size_query(value);
                    save_case(out, &CaseResult { elapsed_ms: None,
                        case: "Q-REFS-size-query".into(), binary_sha256: executable_sha256()?, verdict, iterations,
                        detail: "zero-capacity size queries recorded separately from token copies; returned allocation size must contain whole records".into(), evidence: Vec::new(),
                    })?;
                    save_case(out, &CaseResult { elapsed_ms: None, case: "Q-REFS-layout".into(), binary_sha256: executable_sha256()?, verdict: super::probe::pf_layout(value), iterations: super::probe::pf_read_count(value),
                        detail: "84-byte stride, 16-byte request, ioctl number and nonzero-capacity size/order observations compared with whole-record newest-first copy-loop hypothesis".into(), evidence: Vec::new() })?;
                }
            } else {
                result.detail = "malformed question output; never qualifies".into();
            }
        } else {
            result.detail = "probe did not emit one complete JSON object".into();
        }
    } else {
        result.detail =
            "probe failed, exceeded its internal deadline, or produced incomplete output".into();
    }
    if pf_violation {
        result.verdict = Verdict::ContractViolation;
        result.detail =
            "pf probe ABI contract violation: O_RDONLY EACCES or ENODEV; see raw observations"
                .into();
    }
    Ok(())
}

fn probe_prerequisites(before: &Snapshot) -> Vec<String> {
    let mut problems = before.inconclusive.clone();
    for key in restore_check::REQUIRED {
        if before.observations.get(key).is_none_or(|e| !e.complete()) {
            problems.push(format!("missing complete preflight {key}"));
        }
    }
    if restore_check::pf_status(&before.observations).is_none() {
        problems.push("unknown preflight pf status".into());
    }
    if !before
        .observations
        .get("scutil-keys")
        .is_some_and(restore_check::valid_key_list)
    {
        problems.push("unrecognized scutil key inventory".into());
    }
    if before.observations.get("scutil-keys").is_some_and(|e| {
        restore_check::key_list(&e.stdout)
            .iter()
            .any(|key| key.starts_with("State:/Network/Service/scupper-qual-"))
    }) {
        problems.push("pre-existing harness SystemConfiguration key".into());
    }
    problems
}

fn probe_restore_checks(out: &Path, name: &str, deadline: Instant) -> Result<()> {
    let first = restore(out, deadline)?;
    let second = restore(out, deadline)?;
    let comparison = restore_check::compare(
        &RestoreEffects {
            already_restored: first.already_restored,
            network_mutations: &first.network_mutations,
            writer_stop_count: first.writer_stop_evidence.len(),
            observations: &first.post_state.observations,
        },
        &RestoreEffects {
            already_restored: second.already_restored,
            network_mutations: &second.network_mutations,
            writer_stop_count: second.writer_stop_evidence.len(),
            observations: &second.post_state.observations,
        },
    );
    write_json(out, &format!("restore-{name}-comparison.json"), &comparison)?;
    if !first.violations.is_empty()
        || !second.violations.is_empty()
        || !comparison.violations.is_empty()
    {
        return Err(format!(
            "restore contract violation: {:?}; {:?}; {:?}",
            first.violations, second.violations, comparison.violations
        )
        .into());
    }
    Ok(())
}
