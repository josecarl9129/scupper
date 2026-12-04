#!/usr/bin/env python3
"""Native tool mutation assertions, on disposable root-staged macOS runners only.

Run as the runner user after staging /private/var/db/scupper-qual, in the dedicated tool-mutants or child-mutants CI group. Each experiment has its own preflight, binary identity,
fsynced resource journal and independently armed restore. Never run cargo as root.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import subprocess
import time

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "crates/scupper-darwin/src/sys.rs"
NATIVE = ROOT / "crates/scupper-mac/src/native/mod.rs"
UAPI_NATIVE = ROOT / "crates/scupper-mac/src/native/uapi.rs"
ARTIFACT_NATIVE = ROOT / "crates/scupper-mac/src/native/artifacts.rs"
UAPI_CODEC = ROOT / "crates/scupper-mac/src/decode/uapi.rs"
STAGE = Path("/private/var/db/scupper-qual")
LOGS = ROOT / "qual-out/r4-native-mutations"
ENV = dict(os.environ, CARGO_BUILD_JOBS="2", RUST_TEST_THREADS="2")
SUDO = ["/usr/bin/sudo", "--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT"]
MUTANTS = [
    ("omit-sigchld-check", SOURCE, "    check_sigchld()?;\n", "",
     "SIGCHLD unsafe disposition allowed spawn"),
    ("omit-cloexec-default", SOURCE, "            | libc::POSIX_SPAWN_CLOEXEC_DEFAULT", "",
     "CLOEXEC_DEFAULT assertion: raw/tool/NativePlatform inherited planted fd or lock dup"),

]
CHILD_MUTANTS = [
    ("skip-socket-so", NATIVE, "socket.so != expected_so", "false",
     "Q-CHILD-B"),
    ("accept-name-alone", NATIVE, "        let expected_so = held.handle.so();",
     '        if scupper_darwin::interface_index(&child.utun).is_ok() { return Ok(Tunnel { name: child.utun.parse().map_err(|_| SysError::Unknown)?, generation: TunnelGeneration::new(child.generation).map_err(|_| SysError::Unknown)? }); }\n        let expected_so = held.handle.so();',
     "Q-CHILD-EMPTY"),
    ("release-live-child", NATIVE, 'if current.is_some() {', 'if false && current.is_some() {',
     "Q-CHILD-H"),
    ("accept-empty-utun", NATIVE, 'if matches == 0 {', 'if false && matches == 0 {',
     "Q-CHILD-EMPTY"),
    ("reader-clears-cloexec", SOURCE, "cloexec: status & PROC_FP_CLEXEC != 0",
     "cloexec: status & PROC_FP_CLEXEC == u32::MAX", "Q-CHILD-A"),
    ("race-is-pass", NATIVE, "            result => return result,",
     "            Err(error) if socket_race(&error) => return Ok(()),\n            result => return result,",
     "Q-CHILD-G"),
    ("ready-without-listener", NATIVE, "            if ready {",
     "            if ready || child.pid > 1 {", "Q-CHILD-STALE"),
    ("listener-any-path", NATIVE, ".is_some_and(|p| p == expected)",
     ".is_some_and(|p| p == expected || !p.as_os_str().is_empty())", "Q-CHILD-WRONG-PATH"),
    ('uapi-no-peerpid', UAPI_NATIVE, 'if u32::try_from(peer).ok() != Some(held.pid) {',
     'if false && u32::try_from(peer).ok() != Some(held.pid) {', 'Q-UAPI-FOREIGN-B'),
    ('uapi-no-recheck', UAPI_NATIVE, '        child_process(child)?;\n        if Some(child_version(held.pid)?) != held.version {',
     '        if false { child_process(child)?; }\n        if false && Some(child_version(held.pid)?) != held.version {', 'Q-UAPI-REEXEC'),
    ('uapi-nonzero-success', UAPI_NATIVE, 'if errno != 0 {',
     'if false && errno != 0 {', 'Q-UAPI-ERRNO'),
    ('uapi-truncated-success', SOURCE, '            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),',
     "            Ok(0) => { bytes[used] = b'\\n'; used += 1; bytes.truncate(used); return Ok(bytes); },", 'Q-UAPI-TRUNCATED'),
    ('uapi-reuse-timeout', UAPI_NATIVE, '        let fd = self.uapi_open(Some(*generation), deadline)?;\n        let request = uapi::render_set(material);\n        self.trace_call("uapi:write");\n        scupper_darwin::uapi_write_all(fd.as_fd(), &request, Duration::from_secs(deadline.0))\n            .map_err(io_error)?;\n        let reply = scupper_darwin::uapi_read_until_blank_line(\n            fd.as_fd(),\n            uapi::ERRNO_CAP,\n            Duration::from_secs(deadline.0),\n        )\n        .map_err(io_error)?;\n',
     '        thread_local! { static UAPI_REUSE: std::cell::RefCell<Option<OwnedFd>> = const { std::cell::RefCell::new(None) }; }\n        let fd = if let Some(old) = UAPI_REUSE.with(|slot| slot.borrow_mut().take()) { old } else { self.uapi_open(Some(*generation), deadline)? };\n        let request = uapi::render_set(material);\n        self.trace_call("uapi:write");\n        scupper_darwin::uapi_write_all(fd.as_fd(), &request, Duration::from_secs(deadline.0))\n            .map_err(io_error)?;\n        let reply = match scupper_darwin::uapi_read_until_blank_line(\n            fd.as_fd(),\n            uapi::ERRNO_CAP,\n            Duration::from_secs(deadline.0),\n        )\n        { Ok(reply) => reply, Err(error) => {\n            if error.kind() == std::io::ErrorKind::TimedOut { UAPI_REUSE.with(|slot| *slot.borrow_mut() = Some(fd)); }\n            return Err(io_error(error));\n        }};\n', 'Q-UAPI-NO-REUSE'),
    ('uapi-trace-frame', UAPI_NATIVE, '        self.trace_call("uapi:write");',
     '        self.trace_call(std::str::from_utf8(&request).unwrap_or(""));', 'Q-UAPI-SECRET-HYGIENE'),
    ('uapi-unchecked-modes', SOURCE,
     'if !trusted(metadata(&directory), metadata(&socket)) {',
     'if false && !trusted(metadata(&directory), metadata(&socket)) {', 'Q-UAPI-MODES'),
    ('uapi-read-no-auth', UAPI_NATIVE, '        let fd = self.uapi_open(None, deadline)?;',
     '        let held = self.utun.as_ref().ok_or(SysError::Unknown)?;\n        let path = Path::new("/var/run/wireguard").join(format!("{}.sock", held.handle.name()));\n        let fd = scupper_darwin::uapi_connect(&path, Duration::from_secs(deadline.0)).map_err(io_error)?;',
     'Q-UAPI-FOREIGN-B-READ'),
    ('uapi-ignore-roaming', UAPI_CODEC, '((peer.handshake != 0 || peer.rx != 0) || peer.endpoint == Some(material.endpoint))',
     '(peer.endpoint == Some(material.endpoint))', 'Q-UAPI-ROAMING'),

    ('artifact-follow-symlink', ARTIFACT_NATIVE,
     '        std::fs::symlink_metadata(path)',
     '        std::fs::metadata(path)', 'Q-CHILD-L'),
    ('artifact-ignore-interface', ARTIFACT_NATIVE,
     '        !self.holds_artifact_name(name) && scupper_darwin::interface_index(name).is_ok()',
     '        let _ = name; false', 'Q-CHILD-BUSY'),
    ('artifact-first-blocked-returns', ARTIFACT_NATIVE,
     ['                        self.trace_lazy(|| format!("managed_artifacts:{name}:{error:?}"));\n                        first.get_or_insert(error);',
      '                self.trace_lazy(|| format!("cleanup_artifacts:{name}:{error:?}"));\n                first.get_or_insert(error);'],
     ['                        self.trace_lazy(|| format!("managed_artifacts:{name}:{error:?}"));\n                        return Err(error);',
      '                self.trace_lazy(|| format!("cleanup_artifacts:{name}:{error:?}"));\n                return Err(error);'], 'Q-CHILD-ALL'),
    ('artifact-skip-type', ARTIFACT_NATIVE,
     'return Err(SysError::Failed("artifact: symlink"));',
     'return Ok(NameState::Stale(socket.dev(), socket.ino()));', 'Q-CHILD-L'),
    ('artifact-skip-recheck', ARTIFACT_NATIVE,
     'if current.dev() != dev || current.ino() != ino || !current.file_type().is_socket()',
     'if false && (current.dev() != dev || current.ino() != ino || !current.file_type().is_socket())', 'Q-CHILD-M'),
    ('artifact-remove-live', ARTIFACT_NATIVE,
     '        state.removable()?;', '        let _ = state.removable();', 'Q-CHILD-J'),
    ('artifact-other-entry', ARTIFACT_NATIVE,
     '        for name in &names {',
     '        if let Ok(entries) = std::fs::read_dir("/var/run/wireguard") { for entry in entries.flatten() { if let Some(name) = entry.file_name().to_str().and_then(|s| s.strip_suffix(".sock")) { if crate::utun_journal::valid_name(name) { names.insert(name.to_owned()); } } } }\n        for name in &names {', 'Q-CHILD-K'),
    ('artifact-error-complete', ARTIFACT_NATIVE,
     '                Enumeration::Incomplete(error)',
     '                let _ = error; Enumeration::Complete(vec![])', 'Q-CHILD-ERROR'),
    ('artifact-forget-release', ARTIFACT_NATIVE,
     '        names.extend(self.records.history.iter().map(|c| c.utun.clone()));',
     '        names.extend(self.records.history.iter().map(|c| c.utun.clone()));\n        if self.utun.is_none() { names.clear(); }', 'Q-CHILD-I'),
    ('artifact-journal-after-spawn', NATIVE,
     ['        self.record_artifact_name(utun.name())?;\n', '        Ok(result)\n    }\n\n    fn configure('],
     ['', '        let name = self.utun.as_ref().ok_or(SysError::Unknown)?.handle.name().to_owned();\n        self.record_artifact_name(&name)?;\n        Ok(result)\n    }\n\n    fn configure('], 'Q-CHILD-P'),
    ('artifact-corrupt-empty', ARTIFACT_NATIVE,
     '            .map_err(|_| SysError::Failed("artifact names: journal unreadable"))?\n            .clone();',
     '            .cloned().unwrap_or_default();', 'Q-CHILD-P-CORRUPT'),
    ('artifact-probe-bytes', ARTIFACT_NATIVE,
     '                // No UAPI request: connect, identify, then close at this scope.',
     '                let _ = scupper_darwin::uapi_write_all(fd.as_fd(), b"get=1\\n\\n", Duration::from_secs(deadline.0));\n                // No UAPI request: connect, identify, then close at this scope.', 'Q-CHILD-J'),

]



def uapi_killed(name, raw):
    if raw.get("measurement_error") is True:
        return False
    if name in ("uapi-no-peerpid", "uapi-read-no-auth"):
        return (raw["bytes"] > 0 and raw["closed"] == 1
                and raw["child_alive_before"] is True and raw["child_alive_after"] is True)
    if name == "uapi-no-recheck":
        return raw["executions"] == 1 and raw["bytes"] > 0 and raw["refused"] is False
    if name in ("uapi-nonzero-success", "uapi-truncated-success"):
        return raw["refused"] is False and raw["closed"] == 1 and raw["bytes"] > 0
    if name == "uapi-reuse-timeout":
        return raw["connections"] == 1 and raw["closed"] == 0 and raw["refused"] is True
    if name == "uapi-trace-frame":
        return raw["trace_clean"] is False and raw["matched"] is True and raw["differs"] is True
    if name == "uapi-unchecked-modes":
        return raw["connections"] > 0 and raw["bytes"] > 0
    if name == "uapi-ignore-roaming":
        return raw["matched"] is False
    return False


def artifact_killed(name, raw):
    if raw.get("error") or raw.get("measurement_error"):
        return False
    if name == "artifact-skip-type":
        return raw.get("refused") == 2 and raw.get("retained") == 4 and "complete" in raw.get("reasons", []) and raw.get("target_untouched") is True
    if name == "artifact-follow-symlink":
        # Following the link shows as a symlink classified by its target's type
        # (or the stale target listed as ours); nothing may be removed either way.
        symlink = 'Failed("artifact: symlink")'
        reasons = raw.get("reasons", [])
        misread = len(reasons) == 4 and (reasons[0] != symlink or reasons[3] != symlink)
        return ((misread or raw.get("socket_symlink_listed") is True) and raw.get("retained") == 4
                and raw.get("stale_target_untouched") is True and raw.get("target_untouched") is True)
    if name == "artifact-ignore-interface":
        return (raw.get("removed") is True and raw.get("bound_unlisted") is False
                and raw.get("bound_pruned") is False and raw.get("bound_retained") is False)
    if name == "artifact-first-blocked-returns":
        return (raw.get("inventory_incomplete") is True and raw.get("cleanup_refused") is True
                and raw.get("stale_removed") is False and raw.get("blocked_retained") is True)
    if name == "artifact-skip-recheck":
        return raw.get("different_inode") is True and raw.get("refused") is False and raw.get("replacement_untouched") is False
    if name == "artifact-remove-live":
        return raw.get("incomplete") is False and raw.get("cleanup_refused") is False and raw.get("retained") is False and raw.get("bytes") == 0
    if name == "artifact-other-entry":
        return raw.get("listed_only_ours") is False and raw.get("untouched") is False
    if name == "artifact-error-complete":
        return raw.get("incomplete") is False and raw.get("cleanup_refused") is True and raw.get("retained") is True and raw.get("nlink") == 2 and raw.get("read_incomplete") is False and raw.get("read_cleanup_refused") is True and raw.get("read_retained") is True
    if name == "artifact-forget-release":
        return raw.get("real_child") is True and raw.get("econnrefused") is True and raw.get("listed") is False and raw.get("path_absent") is False
    if name == "artifact-journal-after-spawn":
        return (raw.get("flow_interrupted") is True and raw.get("stale_socket") is True
                and raw.get("journal_known") is False and raw.get("listed") is False
                and raw.get("path_absent") is False)
    if name == "artifact-corrupt-empty":
        return (raw.get("incomplete") is False and raw.get("cleanup_refused") is False
                and raw.get("complete_empty") is True and raw.get("retained") is True
                and raw.get("reason") == "complete")
    if name == "artifact-probe-bytes":
        return raw.get("incomplete") is True and raw.get("cleanup_refused") is True and raw.get("retained") is True and raw.get("bytes", 0) > 0
    return False


def command(args, *, check=True, timeout=None):
    return subprocess.run(args, cwd=ROOT, env=ENV, check=check,
                          capture_output=True, text=True, timeout=timeout)


def privileged(args, *, check=True, timeout=None):
    return command(SUDO + args, check=check, timeout=timeout)


def parse_worker_record(name, failure, diagnostics):
    assert failure.returncode == 0 and failure.stdout.strip(), (
        f"{name}: worker record missing, empty or unreadable; {diagnostics}")
    return json.loads(failure.stdout)


def mutation_arm_seconds(child):
    # Match the guard's group ceiling, which covers run, capture and restore.
    source = (ROOT / "crates/scupper-mac/src/qual/guard.rs").read_text()
    import re
    ceiling = re.search(r'"child" => (\d+) \* 60,', source)
    assert ceiling is not None, "child arm ceiling missing"
    return int(ceiling[1]) * 60 if child else 600


def experiment(name, expected, *, child=False):
    started = time.monotonic()
    build = command(["cargo", "build", "-p", "scupper-mac", "--bin",
                     "scupper-mac-qual", "--features", "qualification", "--locked"])
    (LOGS / f"{name}-build.log").write_text(build.stdout + build.stderr)
    stage = STAGE / f"mutation-{name}"
    # install -d must never follow an existing or planted path.
    assert privileged(["/bin/test", "-e", str(stage)], check=False).returncode != 0
    assert privileged(["/bin/test", "-L", str(stage)], check=False).returncode != 0
    privileged(["/usr/bin/install", "-d", "-o", "root", "-g", "wheel", "-m", "0700", str(stage)])
    manifests = LOGS / name
    manifests.mkdir()
    built = []
    executed = []
    # Helper provenance comes from the top-level built-binaries manifest covering
    # qual-out; these experiment manifests additionally prove each installed copy.
    for binary in [Path(ENV.get("CARGO_TARGET_DIR", str(ROOT / "target"))) / "debug/scupper-mac-qual", ROOT / "qual-out/abi-probe", ROOT / "qual-out/tool-child", ROOT / "qual-out/wireguard-go", *sorted((ROOT / "qual-out").glob("child-*")), *sorted((ROOT / "qual-out").glob("uapi-*"))]:
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        built.append(f"{digest}  {binary.name}\n")
        (manifests / "built-binaries-sha256.txt").write_text("".join(built))
        privileged(["/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "0755", str(binary), str(stage / binary.name)])
        staged = privileged(["/usr/bin/shasum", "-a", "256", str(stage / binary.name)]).stdout
        executed.append(staged)
        (manifests / "executed-binaries-sha256.txt").write_text("".join(executed))
        assert staged.split()[0] == digest, (name, binary.name, "built/staged hash mismatch")
    command(["python3", "crates/scupper-mac/qualification/check-artifacts.py", str(manifests)])
    executable = str(stage / "scupper-mac-qual")
    out = stage / "evidence"
    args = ["--out", str(out), "--disposable-runner"]
    try:
        privileged([executable, "preflight", *args])
        privileged([executable, "arm", "--group", "child" if child else "tool", "--after", str(mutation_arm_seconds(child)), *args])
        mode = "child" if child else "tools"
        action = ["run", "--group", "child"] if child else ["r4-tools"]
        result = privileged([executable, *action, *args], check=False, timeout=8 * 60)
        if child:
            for line in result.stdout.splitlines():
                if line.startswith(("Q-CHILD-", "Q-UAPI-")):
                    print(line, flush=True)
        stderr = privileged(["/bin/cat", str(out / f"tool-worker-{mode}.stderr.log")], check=False)
        failure = privileged(["/bin/cat", str(out / f"tool-worker-{mode}.json")], check=False)
        status = privileged(["/bin/launchctl", "print", f"system/net.scupper.qual.r4-{mode}"], check=False)
        diagnostics = (f"{name}: controller stderr:\n{result.stderr}"
                       f"\nworker stderr (read rc={stderr.returncode}):\n{stderr.stdout}{stderr.stderr}"
                       f"\nlaunchd job status (rc={status.returncode}):\n{status.stdout}{status.stderr}"
                       f"\nworker record (read rc={failure.returncode}):\n{failure.stdout}{failure.stderr}")
        (LOGS / f"{name}-assertion.log").write_text(result.stdout + diagnostics)
        if expected is None:
            assert result.returncode == 0, result.stderr + stderr.stdout
        else:
            record = parse_worker_record(name, failure, diagnostics)
            if child:
                observed = privileged(["/bin/cat", str(out / f"{expected}.json")])
                case = json.loads(observed.stdout)
                assert result.returncode != 0 and case["verdict"] == "contract_violation", (name, record, case)
                (LOGS / f"{name}-case.json").write_text(observed.stdout)
                if name.startswith("artifact-"):
                    observations = privileged(["/bin/cat", str(out / "child-rows.json")])
                    row = next(row for row in json.loads(observations.stdout) if row["id"] == expected)
                    assert row["status"] == "fail" and artifact_killed(name, row["raw"]), (name, row)
                    (LOGS / f"{name}-observations.json").write_text(json.dumps(row) + "\n")
                if name.startswith("uapi-"):
                    observations = privileged(["/bin/cat", str(out / "uapi-rows.json")])
                    rows = json.loads(observations.stdout)
                    row = next(row for row in rows if row["id"] == expected)
                    assert row["status"] == "fail" and uapi_killed(name, row["raw"]), (name, row)
                    (LOGS / f"{name}-observations.json").write_text(json.dumps(row) + "\n")
            else:
                assert result.returncode != 0 and expected in record.get("error", ""), (name, result.stderr, record)
            if name == "omit-cloexec-default":
                # Each path must independently detect BOTH deliberately inheritable
                # descriptors. Do not credit an earlier raw-spawn failure alone.
                observed = privileged(["/bin/cat", str(out / "tool-fd-isolation.json")])
                (LOGS / f"{name}-tables.json").write_text(observed.stdout)
                tables = json.loads(observed.stdout)
                for family in ["raw", "tool", "native"]:
                    assert not tables[f"{family}_isolated"], (family, tables)
                    assert all(fd in tables[family] for fd in tables["planted"]), (family, tables)
            print(f"KILLED by native qualification assertion: {name}", flush=True)
    finally:
        restored = privileged([executable, "restore", *args], check=False)
        (LOGS / f"{name}-restore.log").write_text(restored.stdout + restored.stderr)
        elapsed = time.monotonic() - started
        (LOGS / f"{name}-timing.json").write_text(json.dumps({"experiment": name, "wall_seconds": elapsed}) + "\n")
        print(f"TIMING {name}: {elapsed:.3f} s (build/preflight/arm/assertion/restore)", flush=True)
        # Preserve independent recovery until restore has succeeded.
        assert restored.returncode == 0, restored.stdout + restored.stderr
        service = f"system/net.scupper.qual.restore-mutation-{name}"
        privileged(["/bin/launchctl", "bootout", service], check=False)
        assert privileged(["/bin/launchctl", "print", service], check=False).returncode != 0
        # Retain protected experiment evidence for inspection; only the
        # journaled fixture tree is removed by restore, never recursive shell rm.


if __name__ == "__main__":
    assert platform.system() == "Darwin", "native mutations require macOS"
    assert ENV.get("GITHUB_ACTIONS") == "true" and ENV.get("RUNNER_ENVIRONMENT") == "github-hosted"
    parser = argparse.ArgumentParser()
    parser.add_argument("--group", choices=("tool", "child"), required=True)
    group = parser.parse_args().group
    LOGS = ROOT / f"qual-out/r4-native-{group}-mutations"
    LOGS.mkdir(parents=True, exist_ok=True)
    originals = {path: path.read_bytes() for path in [SOURCE, NATIVE, UAPI_NATIVE, UAPI_CODEC, ARTIFACT_NATIVE]}
    campaign_started = time.monotonic()
    try:
        for name, path, before, after, expected in (CHILD_MUTANTS if group == "child" else MUTANTS):
            source = originals[path].decode()
            edits = zip(before, after) if isinstance(before, list) else [(before, after)]
            for old, new in edits:
                assert source.count(old) == 1, (name, "mutation anchor not unique")
                source = source.replace(old, new)
            path.write_text(source)
            try:
                experiment(name, expected, child=name in {row[0] for row in CHILD_MUTANTS})
            finally:
                path.write_bytes(originals[path])
    finally:
        for path, original in originals.items():
            path.write_bytes(original)
    assert all(path.read_bytes() == original for path, original in originals.items())
    experiment(f"restored-{group}-baseline", None, child=group == "child")
    elapsed = time.monotonic() - campaign_started
    (LOGS / "campaign-timing.json").write_text(json.dumps({"group": group, "wall_seconds": elapsed}) + "\n")
    print(f"TIMING {group} campaign: {elapsed:.3f} s", flush=True)
    print("RESTORED: exact native/sys.rs bytes; selected native baseline passed", flush=True)
