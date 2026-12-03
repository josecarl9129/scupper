# R8p: own-path socket cleanup

Implemented native own-path inventory and guarded stale-socket removal, the fake
states and shared safety checks, Q-CHILD I–P fixtures, seven native mutations,
and path-specific fixture restoration. No commit was made.

**Remaining requirement:** Q-CHILD-N does not yet exercise a full native engine
Leave. Native DNS and route cleanup/readback are still unimplemented. Its socket
sequence is measured, but `full_engine_leave=false` makes its required oracle
fail. Consequently the macOS child qualification and restored mutation baseline
are not ready to pass. This report does not claim the full acceptance criteria
are met. All executable Linux checks listed below pass; macOS execution remains
for reviewer CI on 15 and 26.

## Name source

`Engine.child` and `NativePlatform.records.history` hold `Child`, including
`child.utun`. The engine clears its current child after StopChild. Native spawn
history survives reaping and ReleaseUtun. The snapshot contains cleanup progress
(`machine.pending_cleanup`), generation reservations and image history, but it
does **not** contain `Child` or the utun names. Image UUIDs cannot reconstruct
names, and image history can reset on a different boot.

The adapter keeps every name in its spawn history, deduplicated, for its entire
lifetime. It does not drop names after unlink or after an absence read. Thus a
later ClearIntent inventory still checks the path after ReleaseUtun, including
a path recreated by another process or reused by a later child generation.
Partial native spawn records are included too.

The first physical A/B snapshot reads establish whether earlier names could
be unknown. Each copy must validate as an unused installation: default lifecycle,
no generation reservation, references, previous helper or requests, and known
empty image history. Both reads must establish this. Subsequent writes or reads
cannot repair a failed origin proof. Missing, short, corrupt, unreadable or
uninitialized copies return `artifact names: snapshot unreadable or uninitialized`.
A validated state that cannot establish an unused installation returns
`artifact names: prior spawn names unavailable`.

Normal engine startup supplies those reads through `poll_copy`, before its
writes and effects. Direct qualification inventory can perform the same bounded
reads. A fresh install reaches Complete(empty) after its installer-created,
validated initial A/B copies are read, with no children in spawn history. Empty
or unread storage never establishes a fresh install.

After a restart with a recorded generation, this design cannot reconstruct the
names. Q-CHILD-P therefore requires Incomplete with the precise unavailable-name
reason, cleanup refusal, and the stale socket unchanged. It expressly rejects
Complete(empty). This is the conservative restart outcome permitted by the
brief, with an availability cost: automatic stale cleanup after such a restart
still needs durable name integration in a later change. No new durable store or
snapshot schema was introduced.

## Platform contract

No Platform signatures or engine call sites changed. Cleanup order remains
StopChild, CleanupArtifacts, RemoveAnchor, ReleaseUtun; later ClearIntent still
requires a fresh complete absence inventory.

`platform/artifacts.rs` provides the shared absent/stale/live/other/unknown
states, common inventory/removal checks and the vnode-swap refusal oracle. The
fake and native fixtures use these checks. The fake adds independently modelled
recorded-name states, unrelated entries and a swap event; existing engine fault
and cleanup tests retain their original behavior.

## Native behavior

Only `/var/run/wireguard/<recorded-name>.sock` is inspected. No directory listing
is used. ENOENT is clean. Symlinks, files, directories, other types, wrong owners,
extra links, metadata failures and deadline expiry withhold completeness, with
separate reasons. The directory must satisfy the existing R8o predicate:
directory, root owner, and no group/other write bits.

For an eligible socket the existing deadline-bound nonblocking connector opens
one connection. No bytes are sent. ECONNREFUSED identifies a stale socket. A live
peer is checked with LOCAL_PEERPID: an owned running child yields exactly
`owned child still listening`; another peer yields the foreign-listener reason.
The descriptor closes immediately after that observation.

Cleanup classifies again, retains dev/ino, then re-lstats immediately before
unlink. A dev/ino or type change produces
`artifact: path changed before unlink`. Disappearance is success. Live and
unknown paths are retained. Production never chmods or removes the directory.
Trace entries identify the operation, recorded utun name and reason.

## Cases and oracles

Each case has a manifest entry, raw row and compact controller summary. The
Python validator recomputes the result and rejects missing or contradictory
observations. Existing child and child-mutants matrix cells are reused.

| Case | Oracle |
| --- | --- |
| Q-CHILD-I | Real wireguard-go SIGKILL leaves a socket; ECONNREFUSED; inventory still lists it after release; cleanup removes it; fresh inventory is Complete(empty). |
| Q-CHILD-J | After termination, atomically rename a foreign live listener to the recorded path; inventory is Incomplete, cleanup refuses, vnode survives, foreign stub receives zero bytes and connections close. |
| Q-CHILD-K | A stale socket under a different numeric utun name, binary regular file, symlink to our path and directory retain metadata and content; only the recorded stale socket is listed and removed; re-read is empty. |
| Q-CHILD-L | A symlink, regular file and directory at our path each produce Incomplete and cleanup refusal; their vnodes and the symlink target bytes survive. |
| Q-CHILD-M | A hook atomically replaces a classified stale socket with another stale socket; the vnode-change error is required, the fresh inventory still sees the replacement, and its vnode survives. |
| Q-CHILD-N | Native termination, socket cleanup, anchor removal, release and fresh empty socket inventory are measured in order. Interface linger is recorded for a two-second observation window and never gates success. **Full engine Leave is not implemented in this case, so its `full_engine_leave` oracle fails.** |
| Q-CHILD-O | Real name reuse across release and spawn (qualification requests the released kernel unit); stale UAPI configure fails with connection refused while still held, and fails after release; wireguard-go startup replaces the stale inode; the new child authenticates a get read. The row identifies startup as the remover. |
| Q-CHILD-P | Drop/re-create NativePlatform against the same persisted generation reservation and stale socket; unavailable-name Incomplete, cleanup refusal, preserved vnode, never Complete(empty). |
| Q-CHILD-OWNED-LIVE | A real owned running child's listener causes the exact sequencing error; cleanup refuses and preserves the vnode. |
| Q-CHILD-ERROR | Extra links withhold completeness and removal; a qualification metadata-read fault also withholds completeness and removal, preserving the socket. |
| Q-CHILD-RESTORE | A separate worker leaves six journaled fixtures, then receives SIGKILL and bootout; its group disappears while paths remain; path restoration removes them; a second call makes no changes or errors; an external symlink target survives. |

The metadata-read fault enters the same lstat-result classification branch as
an I/O failure; it is not an unavailable-environment result. It supplements the
real extra-link metadata check.

## Native mutations

The campaign requires the named case to report a contract violation and the
specific observations below. Measurement failures or missing fields cannot
count as a kill. Portable tests check both positive faults and rejected missing
or error observations. All seven mutation edits compile for Darwin; execution
and actual kills are not claimed from Linux.

| Mutation | Required case and observed fault |
| --- | --- |
| artifact-skip-type | L: symlink accepted into the stale inventory; only two of three type cases refuse; all vnodes and the target survive. |
| artifact-skip-recheck | M: different replacement inode, cleanup succeeds and replacement disappears. |
| artifact-remove-live | J: inventory accepts the listener, cleanup succeeds, listener vnode disappears, zero bytes sent. |
| artifact-other-entry | K: unrelated numeric utun socket enters inventory and is removed. |
| artifact-error-complete | ERROR: invalid metadata and the injected metadata read failure produce Complete; cleanup still refuses and the socket survives. |
| artifact-forget-release | I: a confirmed stale real-child socket is omitted after release and remains on disk. |
| artifact-probe-bytes | J: foreign peer receives bytes despite inventory/cleanup refusal and retained vnode. |

There are now 24 child mutations plus one restored baseline. The job allows
210 minutes and the campaign step 135 minutes. The child job allows 125 minutes,
its run step 40 minutes, its worker 25 minutes and its independently armed
restore 3,900 seconds. Manifest, workflow and worker budget checks cover these
values. The restored baseline will still fail case N until full native Leave is
implemented; the campaign does not waive that case.

## Restore integration

`r4-wireguard-path` records each direct fixture entry before creation. A persistent
qualification callback journals every expected child socket before spawn, even
when spawn later fails. The wrong-path child fixture, temporary listeners,
foreign stubs and UAPI hard links also write intents before creation.

Restore validates the direct runtime-directory scope, uses lstat, unlinks files,
sockets and symlinks without following targets, and removes only empty fixture
directories. Missing paths succeed. Existing job/group and writer fences precede
normal resource restoration. Completed-resource verification recognizes the new
intent kind. The crash fixture uses a separately journaled launchd job and the
same path-restoration helper twice. The original independent restore remains
armed if either worker or controller dies.

## Deviations and remaining work

- Full native engine Leave (N) remains incomplete because DNS and route
  cleanup/readback are unimplemented. The case requires full engine execution
  and therefore fails; its socket-only measurement is not accepted as a pass.
- Restart (P) uses the explicitly permitted conservative outcome. Existing
  snapshots cannot recover the names, so inventory stays Incomplete and cleanup
  refuses. No additional durable store or engine signature was introduced.
- ERROR injects a metadata read failure at the own-path lstat boundary. A root
  runner cannot reliably obtain EACCES by changing a fixture's permissions;
  this keeps the required read-error observation deterministic. The extra-link,
  wrong-type and listener cases use real filesystem and socket observations.
- Name reuse requests the released unit through a qualification-only selector;
  production still requests the kernel's next available unit. The handle and
  both wireguard-go processes are real.

## New C libc calls

None. No C probes or stubs were changed. Socket probing reuses the existing
Darwin Rust boundary and the existing macOS UAPI stub.

## Files changed

- `.github/workflows/ci.yml`
- `REPORT-r8p.md`
- `crates/scupper-mac/src/native/artifacts.rs`
- `crates/scupper-mac/src/native/mod.rs`
- `crates/scupper-mac/src/platform.rs`
- `crates/scupper-mac/src/platform/artifacts.rs`
- `crates/scupper-mac/src/platform/fake.rs`
- `crates/scupper-mac/src/qual/child.rs`
- `crates/scupper-mac/src/qual/child_artifacts.rs`
- `crates/scupper-mac/src/qual/guard.rs`
- `crates/scupper-mac/src/qual/jobs.rs`
- `crates/scupper-mac/src/qual/journal.rs`
- `crates/scupper-mac/src/qual/model.rs`
- `crates/scupper-mac/src/qual/resources.rs`
- `crates/scupper-mac/src/qual/probe.rs`
- `crates/scupper-mac/src/qual/tool.rs`
- `crates/scupper-mac/src/qual/uapi.rs`
- `crates/scupper-mac/tests/r4_native_mutations.py`
- `crates/scupper-mac/qualification/README.md`
- `crates/scupper-mac/qualification/child_artifacts.py`
- `crates/scupper-mac/qualification/manifest.json`
- `crates/scupper-mac/qualification/test_artifacts.py`
- `crates/scupper-mac/qualification/test_child_artifacts.py`
- `crates/scupper-mac/qualification/test_uapi_artifacts.py`

## Verification

- `cargo test -p scupper-mac -p scupper-darwin --all-features --locked --quiet`:
  passed; 989 scupper-mac tests, 10 Darwin boundary tests and the compile-fail
  doctest. The two old case-count/timer expectations were updated before the
  final successful run.
- `cargo test -p scupper-mac --all-features --locked platform::artifacts:: --quiet`:
  all four focused artifact/name-source tests passed.
- `cargo clippy -p scupper-mac -p scupper-darwin --target aarch64-apple-darwin --all-targets --locked -- -D warnings`:
  passed.
- The same Darwin clippy command with `--all-features`: passed.
- Linux clippy for both crates, all targets/all features, locked, warnings denied:
  passed.
- `cargo fmt --all -- --check`: passed.
- `python3 -m unittest discover -s crates/scupper-mac/qualification -p 'test*artifacts.py'`:
  109 tests; 108 passed, one Darwin SDK test skipped on Linux.
- Each of the seven additional mutation edits was Darwin compile-checked and
  its source restored. Runtime mutation kills require reviewer CI.
- `git diff --check`: passed.

The wrapper-provided `CARGO_TARGET_DIR` was retained throughout. No worktree
build directory was created. Generated Cargo output, Python bytecode and the
local temporary test directory were removed after verification.

macOS socket execution, real wireguard-go measurements, worker-death restoration
and mutation kills cannot execute on this Linux host. No macOS assumption-holds
result is claimed. In addition to those runtime results, full native engine
Leave in case N still requires implementation.

## Fix 1

This section supersedes the earlier name-source decision, case N/P requirements,
mutation counts and budgets. Native artifact inventory no longer depends on A/B
snapshot origin reads. No Platform signature changed.

The adapter owns `Paths.root/utun-names` (production namespace:
`/private/var/db/scupper/utun-names`). It is a root-owned regular file with exact
mode 0600. Version 1 begins with `scupper-utun-names 1\n`; subsequent lines each
contain one `utun<digits>` name and a newline. Names are sorted and unique.
Malformed lines, missing final newlines, duplicate names, unknown versions,
symlinks, unreadable files and wrong ownership or permissions refuse inventory
with `Incomplete(Failed("artifact names: journal unreadable"))`; cleanup returns
Err. Owner validation is injectable in the portable tests.

The journal is read on first use. ENOENT is the empty set: no earlier helper
version created native child sockets, and deleting the journal can leave only
stale sockets, which refuse connections and which wireguard-go removes when it
next starts at that name. This reasoning is also in the journal module doc.
Inventory is the union of journal names and in-memory spawn history. The former
snapshot origin proof and unavailable-name error path have been removed.

Immediately after utun creation, before posix_spawn, spawn writes the expanded
name set to a new 0600 temporary file, fsyncs it, renames it over the journal and
fsyncs the state directory. It also verifies that the new file is root-owned.
Failure returns Err and drops the unshared utun; no child exists. Even an already
recorded name is synced again before spawning. Thus a child cannot create a
product socket whose name was never made durable.

A name is pruned only following a fresh absent classification in inventory or
cleanup and only when no HeldUtun holds that name. Unlink alone does not prune.
Failed rewrites retain the previous in-memory name set, so the next inventory
checks the path again; failures before rename also preserve the old file. Spawn
history continues to contribute names after reaping and release.

Changed and added cases:

| Case | Required observations |
| --- | --- |
| Q-CHILD-P | Interrupt the helper-side flow after real wireguard-go readiness; SIGKILL and reap the child, leaving a socket that refuses connections. Drop and re-create NativePlatform on the same root. The journal contains its name, inventory lists it, cleanup removes it, a fresh inventory is Complete(empty), and the journal no longer contains the name. |
| Q-CHILD-P-CORRUPT | Corrupt the journal before adapter reconstruction with a real stale socket present. Require Incomplete with the exact journal reason, cleanup refusal, unchanged socket metadata and no Complete(empty). |
| Q-CHILD-N: adapter cleanup in engine order | Terminate and reap the child, run the shared process sweep, then cleanup_artifacts, remove_anchor, release_utun and a fresh Complete(empty) inventory. Require successful sweep and the ordered trace, including two process enumerations. Record interface linger for up to two seconds without requiring disappearance. |

N measures the implemented adapter sequence. Full native Leave waits for native
routes and DNS in a later round. No case requires an unimplemented native method,
and the restored mutation baseline requires the same N oracle as the normal
child run. Native execution of that baseline still requires macOS.

New and retained mutations:

| Mutation | Case and fault required for a kill |
| --- | --- |
| artifact-journal-after-spawn | P: move the write past posix_spawn and the qualification interruption. After restart, a confirmed stale real-child socket remains, its journal name is missing, and inventory omits it. The interruption returns an error from the helper-side spawn flow; the case then drops the adapter. |
| artifact-corrupt-empty | P-CORRUPT: suppress journal read errors. Require false Complete(empty), cleanup success, the unchanged stale socket, and loss of the journal refusal reason. |
| artifact-forget-release | I: omit both journal and history names after release. Require a confirmed stale real-child socket omitted from inventory and still present on disk. |

The other six artifact mutations retain their existing case-specific oracles.
Mutation edits support multiple replacements for the journal write relocation;
all source bytes are restored after each experiment. The two new edits and the
updated forget-release edit were compile-checked for Darwin.

The child mutation campaign now has 26 edits plus one restored baseline. Its
step budget is 110 minutes; the job ceiling is 179 minutes, below 180. The manifest
reserves 52 minutes outside the campaign, leaving 127 minutes for the campaign,
its ten-percent slack and final restore. The child cell retains a 40-minute run
step and 125-minute job ceiling. Measured macOS child and child-mutants durations
are unavailable on this Linux host; these limits are scheduling expectations,
not measured performance. The child controller writes `child-timing.json`,
including its restoration case; the worker records elapsed `wall_seconds`. The
campaign writes `campaign-timing.json`, and each experiment retains its existing
build/preflight/arm/assertion/restore timing JSON. macOS CI must supply
those measurements to establish the actual runtime and restored baseline result.

Portable journal tests cover missing and unreadable entries, symlinks, invalid
lines, unknown versions, duplicate names, wrong mode and injected wrong owner,
atomic replacement, restart reads, add/remove, temporary-file cleanup, and a name
surviving failed rewrites in memory and on disk. Python tests independently
recompute the updated case and mutation oracles and reject missing observations.

Final verification:

- `cargo test -p scupper-mac -p scupper-darwin --all-features --locked --quiet`:
  991 scupper-mac tests passed (245.71 seconds), 10 Darwin boundary tests passed,
  and the compile-fail doctest passed.
- `cargo test -p scupper-mac --all-features --locked utun_journal:: --quiet`:
  all four focused journal tests passed.
- Both Darwin clippy runs passed with warnings denied: scupper-mac and
  scupper-darwin, target aarch64-apple-darwin, all targets, locked, once with
  default features and once with all features.
- Linux clippy for both crates, all targets/all features, locked, warnings
  denied: passed.
- Python artifact tests: 109 tests, 108 passed and one Darwin SDK test skipped
  on Linux (final run: 9.936 seconds).
- The two new mutations and the updated forget-release mutation each compiled
  for Darwin with all targets/all features; exact source bytes were restored.
- `cargo fmt --all -- --check` and `git diff --check`: passed.

The wrapper-provided CARGO_TARGET_DIR was retained. Generated Cargo output and
local test temporary files were removed. No C files were changed and no commit
was made. Real socket qualification, native mutation kills, the restored native
baseline and native runtime measurements require macOS; none are claimed from
Linux.
