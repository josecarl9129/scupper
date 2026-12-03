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
]



def command(args, *, check=True):
    return subprocess.run(args, cwd=ROOT, env=ENV, check=check,
                          capture_output=True, text=True)


def privileged(args, *, check=True):
    return command(SUDO + args, check=check)


def parse_worker_record(name, failure, diagnostics):
    assert failure.returncode == 0 and failure.stdout.strip(), (
        f"{name}: worker record missing, empty or unreadable; {diagnostics}")
    return json.loads(failure.stdout)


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
    for binary in [ROOT / "target/debug/scupper-mac-qual", ROOT / "qual-out/abi-probe", ROOT / "qual-out/tool-child", ROOT / "qual-out/wireguard-go", *sorted((ROOT / "qual-out").glob("child-*"))]:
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
        privileged([executable, "arm", "--after", "600", *args])
        mode = "child" if child else "tools"
        action = ["run", "--group", "child"] if child else ["r4-tools"]
        result = privileged([executable, *action, *args], check=False)
        if child:
            for line in result.stdout.splitlines():
                if line.startswith("Q-CHILD-"):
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
    originals = {path: path.read_bytes() for path in [SOURCE, NATIVE]}
    try:
        for name, path, before, after, expected in (CHILD_MUTANTS if group == "child" else MUTANTS):
            source = originals[path].decode()
            assert source.count(before) == 1, (name, "mutation anchor not unique")
            path.write_text(source.replace(before, after))
            try:
                experiment(name, expected, child=name in {row[0] for row in CHILD_MUTANTS})
            finally:
                path.write_bytes(originals[path])
    finally:
        for path, original in originals.items():
            path.write_bytes(original)
    assert all(path.read_bytes() == original for path, original in originals.items())
    experiment(f"restored-{group}-baseline", None, child=group == "child")
    print("RESTORED: exact native/sys.rs bytes; selected native baseline passed", flush=True)
