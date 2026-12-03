# R8o: authenticated UAPI

Implemented the portable codec, qualification material constructor and native
UAPI set/get exchange. Each call validates the held generation, opens the
wireguard-go path socket, checks `LOCAL_PEERPID`, then rechecks child start,
exec version and zombie state before writing. One absolute sleep-counting
monotonic deadline covers connect, authentication, write and read. Every
connection is dropped after that call; buffers holding keys are zeroized.

Production has no material source and returns exactly
`SysError::Failed("uapi material: no install record before 5a3")` for UAPI
configure and read. `Config`, `InstallRecord` and `Setting::Uapi` are unchanged.
Other configuration keys retain their existing unimplemented result and trace.
The module documents that XNU `last_pid` identifies the last process to touch
the socket, rather than exclusive ownership, within the trusted pinned-child
model.

The codec rejects framing and section errors, unknown/duplicate fields,
noncanonical networks, duplicate networks, nonterminal errno and oversized
frames. Readback requires one matching peer, key, network set, keepalive and
listen port (zero intent permits any port). Endpoint roaming is accepted after
handshake/receive activity. Peer storage reserves capacity before holding keys,
so growth cannot leave key copies in an old allocation. The material has no
formatting, cloning, serialization or equality implementation; a compile-fail
example checks the absence of Debug.

Q-CHILD part 1 measurements are unchanged. Q-UAPI runs afterward in the existing
`child` worker. The existing `child-mutants` campaign now includes eight UAPI
mutations, for 16 mutations and one restored baseline. No matrix cells were
added. The child job allows 110 minutes, its run step 35 minutes and its worker
20 minutes; recovery is armed for 3,300 seconds. The mutation job allows 155
minutes with a 90-minute campaign step. Manifest and workflow ceiling checks
cover these changes.

The engine test
`uapi_timeout_recovers_stops_sweeps_releases_then_uses_a_new_generation`
asserts timeout, recovery cleanup selection, child termination, two post-kill
process inventories, utun release, then spawn with a larger generation and new
pid. No fake behavior changed.

## Q-UAPI cases and oracles

All reply-failure cases also require observed socket closure and elapsed adapter
time no greater than its deadline plus 300 ms. Count observation has its own
bounded wait, separate from the measured adapter duration. Evidence contains
only booleans, counts and timings, plus the required secret-scan status.

| Case | Oracle |
| --- | --- |
| Q-UAPI-READ-INPUT | Pause after input: error, one connection closed, bounded time. |
| Q-UAPI-FIRST-LINE | Pause after `errno=0` line: error, closure, bounded time. |
| Q-UAPI-BEFORE-REPLY | Pause before reply: error, closure, bounded time. |
| Q-UAPI-ERRNO | Terminal `errno=1` is an error; connection closes. |
| Q-UAPI-MALFORMED | Invalid reply is an error; connection closes. |
| Q-UAPI-OVERSIZE | Reply reaches the byte cap: error and closure. |
| Q-UAPI-TRUNCATED | Close after the first errno line: error and closure. |
| Q-UAPI-NEVER | No reply: error and closure within the deadline. |
| Q-UAPI-SLOWLORIS | One byte per 400 ms cannot extend the shared deadline. |
| Q-UAPI-FOREIGN-A | Real wireguard-go readiness fails at a live foreign socket; the socket inode survives and the foreign helper receives zero bytes. Its startup liveness probe is counted. |
| Q-UAPI-FOREIGN-B | Substitute a foreign listener after spawn: error, zero received bytes, observed closure. |
| Q-UAPI-STALE | Bound socket without a listener yields ECONNREFUSED and an adapter error. |
| Q-UAPI-ROUNDTRIP | Real set/get returns `Some(Uapi(7))`; changed intent on the same child returns `Ok(None)`. |
| Q-UAPI-GENERATION | Wrong generation fails before connecting. |
| Q-UAPI-NO-MATERIAL | Configure and read fail before connecting. |
| Q-UAPI-REEXEC | Same child execs again while retaining its listener: authentication fails before writing. |
| Q-UAPI-MODES | Writable directory and multiply linked socket both fail before connecting. Directory permissions are journaled before mutation and restored only for the recorded vnode. |
| Q-UAPI-NO-REUSE | Two explicit qualification calls after timeouts produce two separate, closed connections. Engine recovery separately proves a new child generation. |
| Q-UAPI-ROAMING | A deterministic pinned-format get reply accepts a changed endpoint after handshake/receive activity. No external traffic is needed. |
| Q-UAPI-SECRET-HYGIENE | Real roundtrip succeeds and no private-key representation reaches the trace. |

Each case scans its output tree in-process for the private key as lowercase
hex, uppercase hex, base64 and raw bytes. A final scan occurs after publishing
all case files; `uapi-secret-scan.json` must record `secret_scan=clean`.
The artifact validator requires all 20 unique rows, recomputes verdicts and
iterations, checks timings and rejects non-scalar evidence. The controller
prints one compact pass/fail summary per case.

## Native mutations

| Mutation name | Change | Required killing case and observation |
| --- | --- | --- |
| `uapi-no-peerpid` | Omit only the peer-pid comparison. | Q-UAPI-FOREIGN-B: foreign listener receives bytes. |
| `uapi-no-recheck` | Skip child start/version recheck. | Q-UAPI-REEXEC: confirmed second exec receives bytes and configure succeeds. |
| `uapi-nonzero-success` | Accept nonzero errno. | Q-UAPI-ERRNO: configure succeeds for errno 1. |
| `uapi-truncated-success` | Supply the missing blank-line byte at EOF. | Q-UAPI-TRUNCATED: configure succeeds for an incomplete reply. |
| `uapi-reuse-timeout` | Retain a timed-out fd and use it on the next call. | Q-UAPI-NO-REUSE: two timed-out calls leave one connection open. |
| `uapi-trace-frame` | Put set-frame bytes in the trace. | Q-UAPI-SECRET-HYGIENE: real roundtrip matches but trace hygiene fails. |
| `uapi-unchecked-modes` | Skip the directory/socket metadata condition. | Q-UAPI-MODES: a request reaches the stub during a metadata refusal case. |
| `uapi-ignore-roaming` | Compare the endpoint after handshake activity. | Q-UAPI-ROAMING: parsed roaming readback no longer matches. |

Each mutation edit was checked to compile for `aarch64-apple-darwin`, then the
original source was restored. The campaign requires the named contract
violation and its specific observed fault; an environment error or missing
measurement cannot count as a kill. Portable artifact tests exercise these
kill conditions. Runtime kills remain for reviewer CI on macOS 15 and 26;
none are claimed from this Linux host. No mutation is knowingly omitted or
weakened.

## Verification

- `cargo test -p scupper-mac -p scupper-darwin --all-features --locked --quiet`: passed (981 scupper-mac tests, 9 scupper-darwin tests and the compile-fail doctest).
- Darwin clippy, all targets, with and without all features, locked and `-D warnings`: both passed.
- Linux clippy for both changed crates, all targets/all features, locked and `-D warnings`: passed.
- `cargo fmt --all -- --check`: passed.
- `python3 -m unittest discover -s crates/scupper-mac/qualification -p 'test*artifacts.py'`: 103 tests, 102 passed and one Darwin SDK test skipped on Linux.
- All eight additional mutation edits cross-compile for Darwin.
- `git diff --check`: passed.
- No worktree `target/` was created; generated Python bytecode was removed. The wrapper-provided `CARGO_TARGET_DIR` was retained throughout.

The macOS SDK ABI probe, stub execution, real wireguard-go roundtrip and native
mutation kills cannot execute on this Linux host. Their cases, compilation,
staging, provenance and validation are wired into the two existing CI groups.
Reviewer CI must establish `assumption_holds` on macOS 15 and 26 and each named
mutation kill.

## Deviations and implementation choices

- The endpoint-roaming case uses a deterministic pinned-format get fixture and
  the production parser/matcher inside the macOS worker. This gives a stable
  kill without network traffic. The separate real roundtrip intentionally has
  no handshake, uses an unused loopback port and installs no routes.
- Pause-after-input and pause-before-reply are separate fixed stub modes at
  the corresponding exchange boundary; both wait for peer closure without
  sending a reply. Slowloris sends one byte per 400 ms.
- The metadata case exercises a writable directory and a socket with two hard
  links. Directory mode changes are journaled before mutation and recovery
  restores only the recorded directory vnode. This also preserves cleanup
  after worker death.
- Qualification adds only a counts-file environment variable for the stub and
  a constructor hook for the live startup collision. Production launch
  environments stay fixed. The foreign listener belongs to the harness and
  is outside the native adapter's child records.

## Files changed

- `.github/workflows/ci.yml`
- `Cargo.lock`
- `REPORT-r8o.md`
- `crates/scupper-darwin/Cargo.toml`
- `crates/scupper-darwin/probe/abi.c`
- `crates/scupper-darwin/probe/uapi-stub.c`
- `crates/scupper-darwin/src/lib.rs`
- `crates/scupper-darwin/src/sys.rs`
- `crates/scupper-mac/Cargo.toml`
- `crates/scupper-mac/qualification/README.md`
- `crates/scupper-mac/qualification/check-artifacts.py`
- `crates/scupper-mac/qualification/manifest.json`
- `crates/scupper-mac/qualification/test_artifacts.py`
- `crates/scupper-mac/qualification/test_uapi_artifacts.py`
- `crates/scupper-mac/qualification/uapi_artifacts.py`
- `crates/scupper-mac/src/decode/mod.rs`
- `crates/scupper-mac/src/decode/uapi.rs`
- `crates/scupper-mac/src/engine/tests/utun.rs`
- `crates/scupper-mac/src/native/mod.rs`
- `crates/scupper-mac/src/native/uapi.rs`
- `crates/scupper-mac/src/qual/child.rs`
- `crates/scupper-mac/src/qual/guard.rs`
- `crates/scupper-mac/src/qual/jobs.rs`
- `crates/scupper-mac/src/qual/journal.rs`
- `crates/scupper-mac/src/qual/model.rs`
- `crates/scupper-mac/src/qual/native.rs`
- `crates/scupper-mac/src/qual/probe.rs`
- `crates/scupper-mac/src/qual/progress.rs`
- `crates/scupper-mac/src/qual/resources.rs`
- `crates/scupper-mac/src/qual/tool.rs`
- `crates/scupper-mac/src/qual/uapi.rs`
- `crates/scupper-mac/tests/r4_native_mutations.py`
