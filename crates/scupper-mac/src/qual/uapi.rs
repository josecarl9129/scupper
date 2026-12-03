//! Authenticated UAPI qualification in the existing child worker.
use super::tool::{
    append, deadline, ensure, fixture, journal_child, journal_platform, journal_wireguard_path, pin,
};
use super::{CaseResult, Result, Verdict, executable_sha256, fs, json, save_case, write_json};
use crate::{
    decode::uapi::UapiMaterial,
    native::{NativePlatform, Paths},
    platform::{ConfigKey, Platform, Setting, SpawnAttributes, SysError},
};
use scupper_core::mac::TunnelGeneration;
use serde_json::Value;
use std::{
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

thread_local! {
    static MEASUREMENT_STEP: std::cell::Cell<&'static str> = const { std::cell::Cell::new("session") };
}
fn step(label: &'static str) {
    MEASUREMENT_STEP.set(label);
}

struct Intent {
    private: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    endpoint: std::net::SocketAddr,
}
impl std::ops::Deref for Intent {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        &self.private
    }
}
pub(super) const CASES: &[&str] = &[
    "READ-INPUT",
    "FIRST-LINE",
    "BEFORE-REPLY",
    "ERRNO",
    "MALFORMED",
    "OVERSIZE",
    "TRUNCATED",
    "NEVER",
    "SLOWLORIS",
    "FOREIGN-A",
    "FOREIGN-B",
    "STALE",
    "ROUNDTRIP",
    "GENERATION",
    "NO-MATERIAL",
    "REEXEC",
    "MODES",
    "NO-REUSE",
    "ROAMING",
    "SECRET-HYGIENE",
    "FOREIGN-B-READ",
    "ERRNO-READ",
    "OVERSIZE-READ",
    "TRUNCATED-READ",
    "REEXEC-READ",
];
const ATTRIBUTES: SpawnAttributes = SpawnAttributes {
    default_signals: true,
    empty_signal_mask: true,
    cloexec_default: true,
    synchronous: true,
};
struct Session {
    p: Option<NativePlatform>,
    sockets: std::sync::Arc<std::sync::Mutex<Vec<PathBuf>>>,
}
impl Session {
    fn p(&mut self) -> &mut NativePlatform {
        self.p.as_mut().unwrap_or_else(|| std::process::abort())
    }
    fn material(&mut self, material: UapiMaterial) {
        self.p = self.p.take().map(|p| p.with_uapi_material(material));
    }
    fn spawn(&mut self, out: &Path) -> Result<crate::platform::Child> {
        step("spawn");
        journal_child(out, std::process::id())?;
        let result = self
            .p()
            .spawn(TunnelGeneration::new(7)?, ATTRIBUTES, deadline(5));
        if let Some(child) = self.p().spawned_children().last().cloned() {
            journal_child(out, child.pid)?;
            self.sockets
                .lock()
                .map_err(|_| "socket cleanup lock")?
                .push(socket(&child.utun));
        }
        Ok(result?)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let Some(p) = self.p.as_mut() else {
            return;
        };
        for child in p.spawned_children().to_vec() {
            let _ = p.kill_process(child.pid, child.start_time, deadline(2));
        }
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            let _ = p.reap_children(deadline(1));
            if p.release_utun(deadline(1)).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        for path in self
            .sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            let _ = fs::remove_file(path);
        }
    }
}
fn socket(name: &str) -> PathBuf {
    Path::new("/var/run/wireguard").join(format!("{name}.sock"))
}
fn material(secret: &Intent, different: bool) -> Result<UapiMaterial> {
    // No packets or routes: keepalive zero and a loopback endpoint at an unused port.
    Ok(UapiMaterial::new(
        Zeroizing::new(**secret),
        secret.public,
        if different {
            "127.0.0.1:9".parse()?
        } else {
            secret.endpoint
        },
        vec![],
        0,
        0,
    )?)
}
fn session(out: &Path, id: &str, binary: &str) -> Result<Session> {
    step("session");
    let root = fixture(out).join(format!("uapi-{id}"));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let binary = std::env::current_exe()?.with_file_name(binary);
    Ok(Session {
        p: Some(journal_platform(
            out,
            NativePlatform::new(Paths::qualification(root))?
                .with_pins(vec![pin(&binary)?], binary)
                .with_uapi_report(&out.join(format!("uapi-{id}-counts.json"))),
        )),
        sockets: std::sync::Arc::default(),
    })
}
pub(super) fn counts(out: &Path, id: &str, predicate: impl Fn(&Value) -> bool) -> Result<Value> {
    step("counts");
    let until = Instant::now() + Duration::from_secs(6);
    loop {
        let parsed = fs::read(out.join(format!("uapi-{id}-counts.json")))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        if let Some(value) = parsed
            && (predicate(&value) || Instant::now() >= until)
        {
            return Ok(value);
        }
        ensure(Instant::now() < until, "UAPI counts observation timed out")?;
        thread::sleep(Duration::from_millis(10));
    }
}
fn attempted(p: &mut NativePlatform, read: bool) -> (bool, u128, u128, &'static str) {
    step(if read { "read" } else { "configure" });
    let end = deadline(2);
    let budget = Duration::from_secs(end.0)
        .saturating_sub(scupper_darwin::monotonic_raw())
        .as_millis();
    let start = Instant::now();
    let result = if read {
        p.read_config(ConfigKey::Uapi, end).map(|_| ())
    } else {
        p.configure(ConfigKey::Uapi, &Setting::Uapi(7), end)
    };
    let reason = match &result {
        Err(SysError::Failed("uapi: peer pid")) => "peer-pid",
        Err(SysError::Failed("uapi: child version")) => "child-version",
        Err(SysError::Failed("uapi: connection refused")) => "connection-refused",
        Err(_) => "other",
        Ok(()) => "success",
    };
    (result.is_err(), start.elapsed().as_millis(), budget, reason)
}
fn configured(p: &mut NativePlatform) -> (bool, u128, u128) {
    let (refused, elapsed, budget, _) = attempted(p, false);
    (refused, elapsed, budget)
}
fn last_step(p: &NativePlatform) -> String {
    p.call_trace()
        .iter()
        .rev()
        .find(|s| s.starts_with("uapi:"))
        .filter(|s| {
            matches!(
                s.as_str(),
                "uapi:connect" | "uapi:peerpid" | "uapi:child-recheck" | "uapi:write"
            )
        })
        .cloned()
        .unwrap_or_else(|| "uapi:other".to_owned())
}
fn bad_mode(out: &Path, id: &str, secret: &Intent) -> Result<Value> {
    let mode = id.strip_suffix("-READ").unwrap_or(id);
    let mut s = session(out, id, &format!("uapi-{}", mode.to_ascii_lowercase()))?;
    s.material(material(secret, false)?);
    s.spawn(out)?;
    let (refused, elapsed, budget, _) = attempted(s.p(), id.ends_with("-READ"));
    let raw = counts(out, id, |v| v["closed"].as_u64().unwrap_or(0) >= 1)?;
    Ok(
        json!({"refused":refused,"closed":raw["closed"],"connections":raw["connections"],"bytes":raw["bytes"],"elapsed_ms":elapsed,"deadline_ms":budget}),
    )
}
fn real(out: &Path, id: &str, secret: &Intent) -> Result<Value> {
    let mut s = session(out, id, "wireguard-go")?;
    if id != "NO-MATERIAL" {
        s.material(material(secret, false)?);
    }
    let c = s.spawn(out)?;
    if matches!(id, "GENERATION" | "NO-MATERIAL") {
        let before = s
            .p()
            .call_trace()
            .iter()
            .filter(|s| s.as_str() == "uapi:connect")
            .count();
        let result = s.p().configure(
            ConfigKey::Uapi,
            &Setting::Uapi(if id == "GENERATION" { 8 } else { 7 }),
            deadline(2),
        );
        let read_refused = if id == "NO-MATERIAL" {
            s.p().read_config(ConfigKey::Uapi, deadline(2)).is_err()
        } else {
            true
        };
        let after = s
            .p()
            .call_trace()
            .iter()
            .filter(|s| s.as_str() == "uapi:connect")
            .count();
        return Ok(
            json!({"refused":result.is_err(),"read_refused":read_refused,"connections":after-before}),
        );
    }
    step("configure");
    s.p()
        .configure(ConfigKey::Uapi, &Setting::Uapi(7), deadline(2))?;
    step("read");
    let matched = s.p().read_config(ConfigKey::Uapi, deadline(2))? == Some(Setting::Uapi(7));
    let listen_port_present = s
        .p()
        .call_trace()
        .iter()
        .any(|s| s == "uapi:get-listen-port-present");
    let trace_clean = s
        .p()
        .call_trace()
        .iter()
        .all(|trace| !contains_secret(trace.as_bytes(), secret));
    s.material(material(secret, true)?);
    let differs = s.p().read_config(ConfigKey::Uapi, deadline(2))?.is_none();
    Ok(
        json!({"matched":matched,"differs":differs,"trace_clean":trace_clean,"generation":c.generation,"listen_port_present":listen_port_present}),
    )
}
pub(super) struct Foreign {
    child: scupper_darwin::Spawned,
}
impl Drop for Foreign {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until
            && self
                .child
                .try_reap()
                .is_ok_and(|w| w == scupper_darwin::Wait::Pending)
        {
            thread::sleep(Duration::from_millis(5));
        }
    }
}
pub(super) fn foreign(out: &Path, id: &str, path: &Path) -> Result<Foreign> {
    foreign_mode(out, id, path, "--foreign")
}
pub(super) fn foreign_mode(out: &Path, id: &str, path: &Path, mode: &str) -> Result<Foreign> {
    step("foreign");
    journal_wireguard_path(out, path)?;
    let binary = std::env::current_exe()?.with_file_name("uapi-errno");
    let report = out.join(format!("uapi-{id}-counts.json"));
    let child = scupper_darwin::spawn(
        &binary,
        &[
            binary.to_str().ok_or("stub path")?,
            mode,
            path.to_str().ok_or("socket path")?,
            report.to_str().ok_or("report path")?,
        ],
        &[],
    )?;
    journal_child(out, child.pid())?;
    let foreign = Foreign { child };
    counts(out, id, |_| true)?;
    Ok(foreign)
}
fn foreign_case(out: &Path, id: &str, secret: &Intent) -> Result<Value> {
    let mut s = session(out, id, "wireguard-go")?;
    s.material(material(secret, false)?);
    if id == "FOREIGN-A" {
        let shared = std::sync::Arc::new(std::sync::Mutex::new(None));
        let copy = shared.clone();
        let output = out.to_owned();
        let sockets = s.sockets.clone();
        s.p = s.p.take().map(|p| {
            p.with_uapi_spawn_hook(move |name| {
                let path = socket(name);
                sockets
                    .lock()
                    .map_err(|_| SysError::Unknown)?
                    .push(path.clone());
                let f = foreign(&output, "FOREIGN-A", &path)
                    .map_err(|_| SysError::Failed("uapi qualification foreign listener"))?;
                let inode = fs::symlink_metadata(&path)
                    .map_err(|_| SysError::Unknown)?
                    .ino();
                *copy.lock().map_err(|_| SysError::Unknown)? = Some((f, path, inode));
                Ok(())
            })
        });
        let refused = s.spawn(out).is_err();
        let state = shared.lock().map_err(|_| "foreign state lock")?;
        let (_, path, inode) = state.as_ref().ok_or("collision listener absent")?;
        let retained = fs::symlink_metadata(path).is_ok_and(|m| m.ino() == *inode);
        let raw = counts(out, id, |v| v["closed"].as_u64().is_some_and(|n| n >= 1))?;
        return Ok(
            json!({"refused":refused,"retained":retained,"bytes":raw["bytes"],"connections":raw["connections"]}),
        );
    }
    let c = s.spawn(out)?;
    let path = socket(&c.utun);
    // Keep the temporary name inside the journaled numeric utun socket scope.
    let temporary = socket("utun4294967293");
    s.sockets
        .lock()
        .map_err(|_| "socket cleanup lock")?
        .push(temporary.clone());
    let _foreign = foreign(out, id, &temporary)?;
    step("replace");
    fs::rename(&temporary, &path)?;
    let child_alive_before = s.p().uapi_child_alive(&c);
    let (refused, elapsed, budget, reason) = attempted(s.p(), id.ends_with("-READ"));
    let last_step = last_step(s.p());
    let child_alive_after = s.p().uapi_child_alive(&c);
    let raw = counts(out, id, |v| v["closed"] == 1)?;
    Ok(
        json!({"refused":refused,"bytes":raw["bytes"],"closed":raw["closed"],"connections":raw["connections"],"elapsed_ms":elapsed,"deadline_ms":budget,"last_step":last_step,"reason":reason,"child_alive_before":child_alive_before,"child_alive_after":child_alive_after}),
    )
}

fn stale(out: &Path, secret: &Intent) -> Result<Value> {
    let mut s = session(out, "STALE", "wireguard-go")?;
    s.material(material(secret, false)?);
    let c = s.spawn(out)?;
    let path = socket(&c.utun);
    // Keep the temporary name inside the journaled numeric utun socket scope.
    let temporary = socket("utun4294967293");
    s.sockets
        .lock()
        .map_err(|_| "socket cleanup lock")?
        .push(temporary.clone());
    step("replace");
    journal_wireguard_path(out, &temporary)?;
    let listener = UnixListener::bind(&temporary)?;
    drop(listener);
    fs::rename(&temporary, &path)?;
    let errno = UnixStream::connect(&path)
        .err()
        .and_then(|e| e.raw_os_error());
    let (refused, elapsed, budget, reason) = attempted(s.p(), false);
    let last_step = last_step(s.p());
    Ok(
        json!({"refused":refused,"econnrefused":errno==Some(61),"elapsed_ms":elapsed,"deadline_ms":budget,"reason":reason,"last_step":last_step}),
    )
}
fn reexec(out: &Path, id: &str, secret: &Intent) -> Result<Value> {
    let mut s = session(out, id, "uapi-reexec")?;
    s.material(material(secret, false)?);
    let c = s.spawn(out)?;
    let pid = rustix::process::Pid::from_raw(i32::try_from(c.pid)?).ok_or("pid")?;
    rustix::process::kill_process(pid, rustix::process::Signal::USR1)?;
    let exec = counts(out, id, |v| v["executions"] == 1)?;
    let (refused, elapsed, budget, reason) = attempted(s.p(), id.ends_with("-READ"));
    let last_step = last_step(s.p());
    let raw = counts(out, id, |v| v["closed"] == 1)?;
    Ok(
        json!({"executions":exec["executions"],"last_step":last_step,"reason":reason,"refused":refused,"bytes":raw["bytes"],"closed":raw["closed"],"connections":raw["connections"],"elapsed_ms":elapsed,"deadline_ms":budget}),
    )
}
fn modes(out: &Path, secret: &Intent) -> Result<Value> {
    let mut s = session(out, "MODES", "uapi-errno")?;
    s.material(material(secret, false)?);
    let c = s.spawn(out)?;
    let path = socket(&c.utun);
    let directory = Path::new("/private/var/run/wireguard");
    let metadata = fs::symlink_metadata(directory)?;
    let original = metadata.permissions();
    append(
        out,
        &json!({"kind":"uapi-directory-mode","path":directory,"dev":metadata.dev(),"ino":metadata.ino(),"mode":original.mode() & 0o7777}),
    )?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o777))?;
    let rejected = s
        .p()
        .configure(ConfigKey::Uapi, &Setting::Uapi(7), deadline(2))
        .is_err();
    fs::set_permissions(directory, original)?;
    let extra = directory.join("utun4294967294.sock");
    // The journaled runtime directory covers this second socket link after death.
    journal_wireguard_path(out, &extra)?;
    fs::hard_link(&path, &extra)?;
    let socket_rejected = s
        .p()
        .configure(ConfigKey::Uapi, &Setting::Uapi(7), deadline(2))
        .is_err();
    step("remove");
    fs::remove_file(&extra)?;
    let raw = counts(out, "MODES", |_| true)?;
    Ok(
        json!({"directory_refused":rejected,"socket_refused":socket_rejected,"connections":raw["connections"],"bytes":raw["bytes"]}),
    )
}
fn no_reuse(out: &Path, secret: &Intent) -> Result<Value> {
    let mut s = session(out, "NO-REUSE", "uapi-never")?;
    s.material(material(secret, false)?);
    s.spawn(out)?;
    let (first, elapsed, budget) = configured(s.p());
    counts(out, "NO-REUSE", |v| v["closed"] == 1)?;
    let (second, elapsed2, budget2) = configured(s.p());
    let raw = counts(out, "NO-REUSE", |v| v["closed"] == 2)?;
    Ok(
        json!({"refused":first && second,"connections":raw["connections"],"closed":raw["closed"],"elapsed_ms":elapsed.max(elapsed2),"deadline_ms":budget.max(budget2)}),
    )
}
fn roaming(secret: &Intent) -> Result<Value> {
    // A deterministic pinned-format reply exercises endpoint roaming without
    // sending traffic or requiring external networking from the CI runner.
    let private = hex(secret, false);
    let mut frame = Zeroizing::new(Vec::with_capacity(1024));
    frame.extend_from_slice(b"private_key=");
    frame.extend_from_slice(&private);
    frame.extend_from_slice(b"\nlisten_port=1\npublic_key=");
    frame.extend_from_slice(&hex(&secret.public, false));
    frame.extend_from_slice(b"\nendpoint=127.0.0.1:9\npersistent_keepalive_interval=0\nlast_handshake_time_sec=1\nrx_bytes=1\nerrno=0\n\n");
    let view = crate::decode::uapi::parse_get(&frame)?;
    Ok(json!({"matched":crate::decode::uapi::matches(&view,&material(secret,false)?)}))
}
fn hex(secret: &[u8; 32], uppercase: bool) -> Zeroizing<Vec<u8>> {
    let digits = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Zeroizing::new(Vec::with_capacity(64));
    for byte in secret {
        out.push(digits[usize::from(byte >> 4)]);
        out.push(digits[usize::from(byte & 15)]);
    }
    out
}
fn base64(secret: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new(Vec::with_capacity(44));
    for bytes in secret.chunks(3) {
        let a = bytes[0];
        let b = bytes.get(1).copied().unwrap_or(0);
        let c = bytes.get(2).copied().unwrap_or(0);
        out.extend_from_slice(&[
            alphabet[usize::from(a >> 2)],
            alphabet[usize::from((a & 3) << 4 | b >> 4)],
            if bytes.len() > 1 {
                alphabet[usize::from((b & 15) << 2 | c >> 6)]
            } else {
                b'='
            },
            if bytes.len() > 2 {
                alphabet[usize::from(c & 63)]
            } else {
                b'='
            },
        ]);
    }
    out
}
fn contains_secret(bytes: &[u8], secret: &[u8; 32]) -> bool {
    [
        secret.as_slice(),
        &hex(secret, false),
        &hex(secret, true),
        &base64(secret),
    ]
    .into_iter()
    .any(|key| bytes.windows(key.len()).any(|w| w == key))
}
fn scan(out: &Path, secret: &[u8; 32]) -> Result<bool> {
    for entry in fs::read_dir(out)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_dir() {
            if !scan(&entry.path(), secret)? {
                return Ok(false);
            }
        } else if ty.is_file() && contains_secret(&Zeroizing::new(fs::read(entry.path())?), secret)
        {
            return Ok(false);
        }
    }
    Ok(true)
}
fn measured(id: &str, raw: &Value) -> bool {
    let bounded = || {
        raw["elapsed_ms"]
            .as_u64()
            .zip(raw["deadline_ms"].as_u64())
            .is_some_and(|(e, d)| d > 0 && d <= 2000 && e <= d + 300)
    };
    let id = id.strip_suffix("-READ").unwrap_or(id);
    match id {
        "ROUNDTRIP" | "SECRET-HYGIENE" => {
            raw["matched"] == true
                && raw["differs"] == true
                && raw["trace_clean"] == true
                && raw["generation"] == 7
                && raw["listen_port_present"].is_boolean()
        }
        "GENERATION" | "NO-MATERIAL" => {
            raw["refused"] == true && raw["read_refused"] == true && raw["connections"] == 0
        }
        "FOREIGN-A" => {
            raw["refused"] == true
                && raw["retained"] == true
                && raw["bytes"] == 0
                && raw["connections"].as_u64().is_some_and(|n| n >= 1)
        }
        "READ-INPUT" if raw["bytes"] != 1 => false,
        "REEXEC"
            if raw["executions"] != 1
                || raw["last_step"] != "uapi:child-recheck"
                || raw["reason"] != "child-version" =>
        {
            false
        }
        "FOREIGN-B"
            if raw["last_step"] != "uapi:peerpid"
                || raw["reason"] != "peer-pid"
                || raw["child_alive_before"] != true
                || raw["child_alive_after"] != true =>
        {
            false
        }
        "FOREIGN-B" | "REEXEC" => {
            raw["refused"] == true
                && raw["bytes"] == 0
                && raw["closed"] == 1
                && raw["connections"] == 1
                && bounded()
        }
        "STALE" => {
            raw["refused"] == true
                && raw["econnrefused"] == true
                && raw["last_step"] == "uapi:connect"
                && raw["reason"] == "connection-refused"
                && bounded()
        }
        "MODES" => {
            raw["directory_refused"] == true
                && raw["socket_refused"] == true
                && raw["connections"] == 0
                && raw["bytes"] == 0
        }
        "ROAMING" => raw["matched"] == true,
        "NO-REUSE" => {
            raw["refused"] == true && raw["connections"] == 2 && raw["closed"] == 2 && bounded()
        }
        _ => {
            raw["refused"] == true
                && raw["closed"] == 1
                && raw["connections"] == 1
                && raw["bytes"].as_u64().is_some_and(|n| n > 0)
                && bounded()
        }
    }
}
pub(super) fn worker(out: &Path) -> Result<bool> {
    let mut private = scupper_darwin::qual_uapi_key();
    private[0] &= 0xf8;
    private[31] &= 0x7f;
    private[31] |= 0x40;
    let endpoint = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let secret = Intent {
        private,
        public: *scupper_darwin::qual_uapi_key(),
        endpoint,
    };
    let mut rows = vec![];
    let mut failed = false;
    for id in CASES {
        step("session");
        let result = match *id {
            "ROUNDTRIP" | "GENERATION" | "NO-MATERIAL" | "SECRET-HYGIENE" => real(out, id, &secret),
            "FOREIGN-A" | "FOREIGN-B" | "FOREIGN-B-READ" => foreign_case(out, id, &secret),
            "STALE" => stale(out, &secret),
            "REEXEC" | "REEXEC-READ" => reexec(out, id, &secret),
            "MODES" => modes(out, &secret),
            "NO-REUSE" => no_reuse(out, &secret),
            "ROAMING" => roaming(&secret),
            _ => bad_mode(out, id, &secret),
        };
        let mut raw = result.unwrap_or_else(
            |_| json!({"measurement_error":true,"measurement_step":MEASUREMENT_STEP.get()}),
        );
        let mut ok = measured(id, &raw);
        rows.push(
            json!({"id":format!("Q-UAPI-{id}"),"status":if ok {"pass"} else {"fail"},"raw":raw}),
        );
        write_json(out, "uapi-rows.json", &rows)?;
        let clean = scan(out, &secret)?;
        ok &= clean;
        raw["secret_scan"] = json!(if clean { "clean" } else { "hit" });
        if let Some(row) = rows.last_mut() {
            *row = json!({"id":format!("Q-UAPI-{id}"),"status":if ok {"pass"} else {"fail"},"raw":raw});
        }
        write_json(out, "uapi-rows.json", &rows)?;
        save_case(
            out,
            &CaseResult {
                case: format!("Q-UAPI-{id}"),
                binary_sha256: executable_sha256()?,
                elapsed_ms: raw["elapsed_ms"].as_u64().map(u128::from),
                iterations: 1,
                verdict: if ok {
                    Verdict::AssumptionHolds
                } else {
                    Verdict::ContractViolation
                },
                detail: format!(
                    "measured={ok} elapsed_ms={} deadline_ms={} closed={} connections={} bytes={} secret_scan={}",
                    raw["elapsed_ms"],
                    raw["deadline_ms"],
                    raw["closed"],
                    raw["connections"],
                    raw["bytes"],
                    if clean { "clean" } else { "hit" }
                ),
                evidence: vec![],
            },
        )?;
        println!(
            "Q-UAPI-{id} {} elapsed_ms={} deadline_ms={} closed={} secret_scan={}",
            if ok { "pass" } else { "fail" },
            raw["elapsed_ms"],
            raw["deadline_ms"],
            raw["closed"],
            if clean { "clean" } else { "hit" }
        );
        failed |= !ok;
    }
    ensure(scan(out, &secret)?, "UAPI output secret scan failed")?;
    write_json(
        out,
        "uapi-secret-scan.json",
        &json!({"secret_scan":"clean"}),
    )?;
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_steps_and_bounded_predicate_are_required() {
        let foreign = json!({"refused":true,"bytes":0,"closed":1,"connections":1,"elapsed_ms":1500,"deadline_ms":1500,"last_step":"uapi:peerpid","reason":"peer-pid","child_alive_before":true,"child_alive_after":true});
        assert!(measured("FOREIGN-B", &foreign));
        assert!(measured("FOREIGN-B-READ", &foreign));
        for (field, value) in [
            ("last_step", json!("uapi:child-recheck")),
            ("reason", json!("other")),
            ("child_alive_after", json!(false)),
            ("child_alive_before", json!(false)),
            ("bytes", json!(7)),
            ("deadline_ms", json!(0)),
            ("deadline_ms", json!(2001)),
            ("elapsed_ms", json!(1801)),
        ] {
            let mut bad = foreign.clone();
            bad[field] = value;
            assert!(!measured("FOREIGN-B", &bad), "{field}");
        }
        let reexec = json!({"refused":true,"bytes":0,"closed":1,"connections":1,"elapsed_ms":1,"deadline_ms":1500,"executions":1,"last_step":"uapi:child-recheck","reason":"child-version"});
        assert!(measured("REEXEC-READ", &reexec));
        let mut bad = reexec;
        bad["last_step"] = json!("uapi:peerpid");
        assert!(!measured("REEXEC", &bad));
        let stale = json!({"refused":true,"econnrefused":true,"elapsed_ms":1,"deadline_ms":1500,"last_step":"uapi:connect","reason":"connection-refused"});
        assert!(measured("STALE", &stale));
        let mut bad = stale;
        bad["reason"] = json!("other");
        assert!(!measured("STALE", &bad));
    }
}
