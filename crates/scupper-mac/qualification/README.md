# Native macOS qualification

Build `scupper-mac-qual` with `--features qualification`. The `smoke`, `probe`,
and isolated `probe-hijack` groups run only on disposable Apple Silicon
GitHub-hosted macOS 15 and 26 runners. None qualifies production enforcement.
The capability experiments are self-contained C programs in [`probes/`](probes/).

Root, `GITHUB_ACTIONS=true`, `RUNNER_ENVIRONMENT=github-hosted`, and
`--disposable-runner` are an **accident guard, not authentication**. The workflow
builds as the runner user, then installs the harness, SDK ABI probe, capability
probes and pinned wireguard-go as root-owned executables under the fresh,
root-owned `0700` directory `/private/var/db/scupper-qual`. Privileged invocations
always execute these staged copies. Protected paths reject symlinks and writable
ancestors. A fixture APFS mountpoint is allowed to have filesystem-selected
metadata; its parent remains protected and recovery matches its image path.

Use one fresh absolute `--out DIR` under that protected directory:

1. `preflight --out DIR --disposable-runner` saves pf status, references, rules,
   anchors, SystemConfiguration keys, routes, interfaces, system identity and
   tool digests. Foreign pf references, a pre-existing production anchor,
   translation or an unsupported architecture make the campaign inconclusive.
   Mutating probes additionally require complete restorable baseline inventories
   and no pre-existing harness keys. Missing translation OIDs are accepted only
   for the exact native-arm64 unknown-OID response.
2. `arm --after 1080 --out DIR --disposable-runner` starts the independent
   `system/net.scupper.qual.restore` launchd worker. It acknowledges its own pid,
   microsecond start, process group, parent, boot session and monotonic deadline.
   A live, independent worker must acknowledge before any experiment starts.
   Use `--after 1500` for the expanded `pf` group.
3. `run --group smoke|probe|probe-hijack --out DIR --disposable-runner` runs the
   selected cell. Alternatively, `probe --name pf-starters --out DIR
   --disposable-runner` runs one experiment. `dns-default` additionally requires
   `--group probe-hijack`, as does the separate `dns-default-minimal` probe. Each named probe may run only once in an evidence
   directory; reruns use a new directory. `capture` remains a guarded read-only
   inventory command.
4. `restore --out DIR --disposable-runner` remains available after ack expiry.
   It serializes recovery, stops the controller and probe processes, then their
   children, checking each pid against its microsecond start before signalling.
   Zombies are treated as stopped writers. It releases live journaled pf tokens,
   flushes journaled fixture anchors, restores initial Disabled pf state with
   `pfctl -d` if necessary, removes fixture keys, closes utuns by killing their
   holders, detaches fixture disk images, and removes owned loopback aliases and
   stale UAPI sockets. It deletes the journaled resolver host clone only when
   destination is 127.0.0.53, gateway is 127.0.0.1, interface is lo0, flags include
   H/W and exclude S, and the clone was absent from preflight. It saves a post-state diff and `Q-RESTORE.json`.

Self-spawned helpers wait on an exec grant until their identity/resource intent
is durably journaled. A parent dying before granting closes the pipe, so the
sentinel exits and closes inherited fds. A completed pf acquisition also journals
its token. Recovery handles death before that token append using the earlier
pfctl acquisition pid/time intent and a bounded raw token inventory. Recovery
uses the ioctl inventory when complete, then falls back to the
`pfctl -s References` PID/process/token/elapsed-age table. If both inventories fail, it
still attempts `pfctl -X` for every durably recorded token and continues the
remaining cleanup, retaining the named inventory failure. A partial
final journal append is preserved separately before truncation, after writers
stop. There remains a pid-reuse window between identity lookup and signalling;
these fixture checks do not make `kill` atomic.

Each probe has its own `scope-NAME/` directory and resource journal. After each
probe, scoped restore runs twice, including after execution or classification
failure. The cell retains each failure and continues with the next probe. Final
restore and comparison run after all selected probes; final and dead-man recovery
visit every scope after stopping all writers. The second restore must perform no
network or writer-stop actions. Both post-states must match preflight for pf enablement,
references, anchors/rules/NAT, keys, routes and interfaces. Route counters and
expiry, link-layer/cloned route cache entries, pf uptime/counters and scutil list
indices are retained raw but are not configuration equality fields. Added SC
keys outside the harness namespaces and explicit key journals are recorded as
`os_drift`; removed preflight keys and added harness keys remain violations. The
journaled resolver clone remains a comparison field until explicitly removed. Network
gateways and tunnel/harness routes remain comparison fields. Missing observations
or configuration drift cause
`contract_violation`. Restore never removes a foreign token or guesses a disk
number. No capability probe loads any pf rules or anchors.

`DIOCGETSTARTERS` uses Darwin `_IOWR('D', 5, 16)` (`0xC0104405`), with
84-byte packed token records and a 16-byte request. An O_RDONLY EACCES or any
ENODEV is a probe contract violation. Zero-capacity size queries are separate
from copy observations and have their own `Q-REFS-size-query` artifact.

Each C program emits one JSON event stream. The harness retains bounded,
redacted stdout/stderr and writes a `measurement` aggregate plus separate named
hypothesis verdicts. `assumption_refuted` and `inconclusive` retain evidence and
pass the cell; `contract_violation` fails it. Measurements and these
capability-probe manifest entries cannot promote an assumption. There are no automatic probe reruns.

The ordinary manifest reserves 57 of each 75-minute cell's minutes for setup,
external restore, export and checks, keeping an 18-minute harness allocation.
The probe group has eight two-minute cases and a separate 77-minute cell
budget with 57 minutes of overhead: 16 minutes plus 10% fits its 20-minute
allocation, as do the cases plus final restore's four-minute maximum. The hijack cell has two one-minute cases including
recovery. `dns-default` runs the DNS-only, OverridePrimary-only and full utun
phases; `dns-default-minimal` runs the no-Router and no-OverridePrimary phases.
Each has a nine-second alarm while keys are owned and a ten-second outer command
deadline. A gated undo sentinel removes both keys on SIGALRM notification,
unexpected parent EOF or its 8.5-second deadline, in addition to temporary-session
teardown. The cell is `continue-on-error` on both pinned runners; the independent
dead-man uses 1080 seconds, as do the other groups except `probe` (1320 seconds),
`pf` (1800 seconds)
and `contracts` (3360 seconds). The timing regression test
requires this deadline to exceed both hijack case budgets plus final restore's
240-second maximum, and to cover the larger probe group plus that maximum.
Final recovery gets its own budget: 10 seconds plus two seconds per incomplete
journal entry or controller plus three seconds per distinct journaled anchor
(counted independently in each scope), capped at 600 seconds for contracts and
240 seconds for other armed groups. A missing or damaged arm acknowledgement
keeps the 600-second cap for recovery, except storage retains its fixed
240-second allowance. Verified completed entries are skipped, including identities of stopped writers; every restore still takes
a post-state snapshot and compares it with preflight. The always-step allows 22
minutes for two restores in contracts and 10 minutes in every other group,
followed by one minute to stop the dead-man and export evidence.

Compiler output is retained in full on native build failures. Artifact checks
remove executables/images and quarantine any remaining UAPI key assignments.
They bind the harness and executed capability binaries to their built and staged
SHA256s. The always-step restores again, stops the dead-man, then exports evidence
through an unprivileged writer, excluding disk images and mount contents.

The existing trampoline probes use Darwin `<fcntl.h>` F_DUPFD_CLOEXEC to keep spawn sources
at fd >=10; `<spawn.h>` actions duplicate them onto targets 0..4. The trampoline
records fd 3's F_GETFD result before exec. Verbose child stdout/stderr are piped,
bounded and redacted, and wait events retain raw status, exit code and signal.
UAPI `get=1` checks `<sys/un.h>` SOL_LOCAL/LOCAL_PEERPID against the child pid;
`<sys/proc_info.h>` supplies socket identity (unit and soi_so). The process probe
compares live p_uuid with both the built file's LC_UUID and the pinned UUID
D4946FC0-C4E2-3F64-A76D-F48900B81CE7. Its private flavor-17 layout remains
explicitly local and size-asserted.

`Q-PROBE-UTUN-DIRECT` spawns the pinned wireguard-go directly, with
SETSIGDEF, SETSIGMASK and CLOEXEC_DEFAULT, `adddup2(high_fd, 3)`, exactly
`PATH=/usr/bin:/bin`, `WG_TUN_FD=3`, `LOG_LEVEL=verbose`, and `-f <real name>`.
The direct child has no exec grant; its socket intent is journaled before spawn
and its pid/start identity immediately afterward. Self-spawned holder and accept
helpers retain the exec grant. There is a spawn-to-journal interval for the direct
child; scoped recovery and the interface comparison remain required.
Stdin/stdout go to `/dev/null`; stderr is continuously drained to a 64 KiB file
per child, with discarded-byte counts retained. The C probe retains its original `not observable` remote-F_GETFD field.
Q-CHILD-A reads PROC_FP_CLEXEC through the same reader on fd 3 (clear) and
on the helper's held source (set). The reader and ABI comparison share named
status-offset and bit constants, including the socket record's fileinfo base.

The `direct-result` rows carry `pass`, `fail` or `env_error` plus raw values.
They cover three seconds of child liveness, the five-second UAPI deadline,
SDK fd/socket censuses, exact successful UAPI reply suffix, socket pointer
identity, both SDK offsets (136/160), peer pid, holder/child death ordering,
50 ms release polls bounded by five seconds, and final cleanup. The interface
suffix is zero-based; the control connect unit and `kcsi_unit` are suffix + 1.
A duplicate and an independent utun are compared while the original is held.
After holder death the orphaned wireguard-go is killed and its disappearance
is checked while launchd performs reaping.

The generic `utun` and wrong concrete name runs repeat the spawn, liveness,
fd census and UAPI measurements in `direct-measurement` rows. Their observed
socket paths are retained. The three local listener/acceptor arrangements record
LOCAL_PEERPID before and after acceptance; the third gates the helper until the
probe has connected and read the peer pid. These rows never determine the verdict.
Required failures produce `contract_violation`, otherwise an environment error
produces `inconclusive`, otherwise the result is `assumption_holds`. Both the
harness and artifact validator recompute this precedence; the artifact validator
also rejects status/raw-value contradictions and incomplete or duplicate results.
This case cannot promote a production assumption. Native compilation uses
`-std=c11 -Wall -Wextra -Werror` in both macOS runner cells.

The pinned source confirms the name-file distinction:
[main.go lines 114–134](https://github.com/WireGuard/wireguard-go/blob/f333402bd9cbe0f3eeb02507bd14e23d7d639280/main.go#L114-L134)
uses CreateTUNFromFile directly for WG_TUN_FD;
[tun_darwin.go lines 123–135](https://github.com/WireGuard/wireguard-go/blob/f333402bd9cbe0f3eeb02507bd14e23d7d639280/tun/tun_darwin.go#L123-L135)
only writes WG_TUN_NAME_FILE from CreateTUN("utun"). Handoff identity therefore
uses the helper-known UTUN_OPT_IFNAME name, with no name-file prerequisite.

DNS phase-network events retain State:/Network/Global/IPv4 values and bracket
`netstat -rn`, `scutil --nwi` and `scutil --dns` observations. Completed lookups
with zero responder queries refute the effect hypothesis. DNS dictionaries set
SupplementalMatchDomainsNoSearch=1. Storage fullness is ENOSPC on a fresh 4096-byte
append after filling, independent of APFS free-block counters; top-up bytes and
f_bavail are retained. Detach gets 30 seconds and then a forced detach attempt.

SC teardown retains the original 100 ready and 100 pre-add kills, plus 20
AddTemporaryValue/SetValue-update kills. The kill-window polling target is 5 ms;
the ten-second reappearance tail polls every 50 ms. `key-polls.samples` contains
[start_ms, completed_ms, registered_key_count, presence_hex] for every poll, so
actual scheduling/IPC delays remain visible. The bounded command capture is
1 MiB per stream to hold this census without truncation. PF starter series now
include n=64, and pf-eexist records a deliberately stale release against an
otherwise harness-owned live token, including reissued-value effects and text.

Native mutation experiments run in separate `tool-mutants` and `child-mutants`
matrix groups on both runners, with `continue-on-error: false`. Tool mutations
have 18 minutes for two experiments and one restored baseline. Their ceilings
are 37 setup + 18 experiments + 10 restore + 1 export + 4 checks = 70 minutes
within a 75-minute job. Child mutations have 40 minutes for eight experiments
and one restored baseline, separately from the tool work. Their ceilings are
37 + 40 + 10 + 1 + 4 = 92 minutes within a 100-minute job. This allows about
4.4 minutes per child experiment, above the earlier 3.6-minute allowance.
The manifest and workflow budget tests enforce both counts and ceilings;
per-experiment timings remain necessary to assess runner scheduling costs.
Each experiment logs build/preflight/arm/assertion/restore wall time, has its own
restore service, and stops that service only after successful restore. The
ordinary `tool` cell has its own fresh preflight and never runs these mutants.

The native helper creates and retains the utun. It directly spawns wireguard-go
with `-f <actual name>`, `WG_TUN_FD=3`, and a high-fd-to-3 dup2 action. The fixed
tool environment does not include WG_TUN_FD. Signal defaults exclude SIGKILL and
SIGSTOP, the signal mask is empty, and CLOEXEC_DEFAULT closes unlisted fds.
Utun socket creation takes the same serialization guard as every native and
qualification Command spawn. The raw descriptor is marked close-on-exec and
duplicated high before releasing the guard; no helper spawn can cross that
window. The artifact source checks enforce coverage of every spawn site.
All Rust allocation precedes the synchronous libc spawn; no Rust callback runs
in its child context. A failed spawn closes the reservation only when no child
can hold fd 3. Once a child exists, the helper retains the reservation until
`release_utun` sees a reap receipt or confirmed absence.

Readiness requires the child's own SO_ACCEPTCONN AF_UNIX listener at the
helper-known UAPI path. Identity checks every child utun socket against the
held kernel socket identity and unit, permits duplicate descriptors, and rejects
an empty set. It brackets the scan with start/group/state and exec-version
checks, re-reads each socket to reject observed replacement races, verifies the
held fd's UTUN_OPT_IFNAME, and requires a live interface index. Neither the
interface name nor a stale socket inode can establish socket identity.
Identity retries only incomplete fd inventory/observation/re-read snapshots,
starting over at most three times within the original deadline. Mismatches and
empty socket sets refuse immediately. Exhausted races deliberately fail closed;
readiness can retry them within its deadline but never credits them as identity.
B measures 1,000 real-child identities over at least three seconds and records
failures by reason. Any remaining failure makes B fail.

The `child` group runs Q-CHILD part 1 under launchd on both runner versions:

| Case | Measurement |
| --- | --- |
| Q-CHILD-A | Observed executable path, main-image UUID and helper parent; fd 3 clear and source set through the same close-on-exec reader |
| Q-CHILD-B | Nonempty shared socket/unit census, high CLOEXEC source, independent socket differs; expected-so substitution rejects a different socket with unit/name unchanged |
| Q-CHILD-C | Held unit rejects a contender with EBUSY |
| Q-CHILD-D | SIGKILL invalidates identity; helper still holds interface/unit; explicit release removes it within two seconds |
| Q-CHILD-E | Helper group contains exactly helper and child initially and before kill; late ppid descendant census contains only the child |
| Q-CHILD-F | Real `/sbin/pfctl -n -f -` through the production tool runner, observed while stdin is open, inherits no utun or deliberately inheritable sentinel |
| Q-CHILD-G | Matching fd 3, stable foreign utun at fd 200 and 128 churning sockets: 1,000 reads, zero successes, nonzero race refusals, reasons counted separately |
| Q-CHILD-H | Live release and second spawn both refused; identity retained |
| Q-CHILD-NO-LISTENER | Shared utun without a UAPI listener fails readiness |
| Q-CHILD-STALE | Shared utun and protected bound socket inode without listening fails readiness |
| Q-CHILD-WRONG-PATH | Shared utun and accepting listener at another path; readiness must time out while identity passes |
| Q-CHILD-INDEPENDENT | Child substitutes an independent utun and opens the expected listener: refused |
| Q-CHILD-EMPTY | Child closes the handed-off socket and opens the expected listener: refused |

The readiness mutation successors are `ready-without-listener` (STALE) and
`listener-any-path` (WRONG-PATH). The other child mutations clear the reader's
close-on-exec observation (A), remove socket equality (B), accept a name alone
(EMPTY), release a live reservation (H), accept an empty socket set (EMPTY),
and turn an exhausted race into success (G). These kills need native CI.
The unit comparison and zero-so comparison are deliberate equivalent mutants:
kernel socket equality implies unit equality, and creation rejects a zero held
identity. A skipped unreadable fd would still encounter G's stable foreign utun;
`race-is-pass` tests the authorization failure directly. The native contract
harness runs its shared contracts without skipping utun handoff.

Readiness negatives require `TimedOut`; INDEPENDENT and EMPTY require their
specific mismatch/empty refusal. B requires the exact substituted-so mismatch;
H requires the held-reservation and live-child errors. Raw rows retain each
reason and the checker rejects unrelated errors.

Each new child result is saved in `child-rows.json` and its case JSON. The
artifact checker requires complete unique rows and recomputes their statuses
and iteration counts. After fixture cleanup, the worker publishes each final case once. The controller prints compact `id status key=value…`
rows to stdout. Q-PROBE-UTUN-DIRECT also prints each required and measurement
row to stdout, with only safe scalar observations; full probe rows remain in
its evidence JSON. Key assignments are redacted before logging.

The child cell reserves 41 minutes setup, 40 run, 10 restore, 1 export and 4
artifact/check minutes within its 125-minute timeout. Independent recovery is
armed for 3,900 seconds; the child worker has a 1,500-second controller bound.
Native kernel measurements require macOS 15 and 26 results; cross-compilation
alone does not establish them.
The helper-death/both-dead reservation residual is measured by
Q-PROBE-UTUN-DIRECT (`holder_killed`, `held_after_holder`, `release_after_both`).
Q-CHILD-D measures child death while the helper remains alive.

Q-LOCK also records every ancestor of both `/Library/Application Support` and
`/private/var/db` and whether a hypothetical root:wheel 0755 child beneath each
would pass the strict ancestor check. These are read-only measurements; modeled
directories are created only inside the journaled scratch tree. The provisional
run path does not settle the 5a3 layout, user traversal or reset/removal policy.
The existing `macos` job's `Clippy portable CLI and release tooling` step already
runs clippy without features, including the adapter and its Darwin dependency.

Storage qualification uses `run --group store` on both native runners. Image setup
has two minutes for a 256 MiB unfilled image and a 4 MiB full image; Q-STORE has
seven minutes, including setup. Image sizes and the off-image evidence check are recorded.
The cell selects each of five create faults 100 times unfilled and 50 times full,
plus three overwrite faults at the same counts, classifies both copies after every
operation, and separately checks full-volume create/overwrite, exact fstat size,
directory F_FULLFSYNC errno, root/copy rejection, read/write races, outstanding
write Busy/TimedOut/wait, and the two-reader/abandon limit. Full means ENOSPC on a
16 KiB block write. Full-volume create failures can precede the selected hook;
that is recorded rather than credited as reaching the hook. Every failure may
leave partial bytes. Synced requires the complete applicable write/sync protocol.
The full-image ordinary overwrite may also fail; it is recorded, with no Synced
credit. The comprehensive concurrency suite (Busy/TimedOut/wait, racing reads,
worker capacity and abandon-discard) runs only on the unfilled image. The full
image performs no reclaim: no slack file, filler truncation/unlink or reserved-B
rename. A is valid and synced before filling; B stays absent on both images (the
fault loops need it absent, and unlinking it on the full image could fail with
ENOSPC). Immediately after the
ENOSPC fill and before destructive faults, `full/race` gates one overwrite of A,
checks Busy and a short wait timeout, starts a racing reader, then releases the
write and makes bounded reads. Valid reads must equal the exact old or new bytes;
Synced must leave exact new bytes. The number of racing reads classified valid
is recorded (`racing_valid_reads`; zero is a recorded coverage gap). The real settled outcome, syscall errno,
post-read bytes and duration are recorded in `store-full-race.json` and phase
evidence. If the race did not fail with ENOSPC, verdict detail records
`"enospc_failure_race":"not exercised"` as a coverage gap. Fault loops continue
from the bytes the race left, without resetting A or freeing the filler. The
`image_state` and `full_concurrency` evidence distinguish this targeted full-state
probe from the unfilled comprehensive suite. The full image remains filled until
detach. No harness evidence is written onto
either image. Every phase writes start/end timestamps, elapsed seconds and
outcome to `store-phases.jsonl`, with completed timings in
`store-hook-counts.json`; unexpected errors name their phase. Budget expiry is
an environment Inconclusive. Both create and Short-copy repair require file then
directory F_FULLFSYNC before Synced. These are **error handling checks only;
crash and power-loss durability are not established**.

The storage fixture tree, images and mounts have write-ahead journal intents.
Image tools wait on an exec gate until their PID/start identity is journaled and synced;
controller death before the grant closes the gate without executing hdiutil. Recovery stops
writers, detaches each image with a 30-second deadline and then a forced retry,
and removes the exact fixture tree only after an attached-image inventory proves
all images absent. Storage qualification reserves the full 240-second final
restore allowance for two images plus post-state capture. Evidence export excludes the fixture tree.
All staged binaries, including isolated tool mutation builds, have complete built
and executed SHA256 manifests checked recursively by `check-artifacts.py`.
Linux runs `tests/r5_storage_mutations.py` and an exhaustive no-feature fault-enum
compile test. The fallback mutant uses a mock successful fsync after a failed
full-sync; actual Darwin syscall behavior remains a native-runner observation.

PF qualification uses `pf` (Q-ENABLE 4 minutes, Q-EEXIST 3 minutes, Q-REFS 15 minutes)
`pf-x` (Q-X 2 minutes) and `pf-x-stale` (Q-X-STALE 2 minutes) on both pinned runners. These cells require pf
Disabled and no starter references at preflight. They journal global-state
intent before mutation and run all pf tools and four churn workers inside a
journaled launchd process group. The existing dead-man/always restore stops
that group before harness-only `pfctl -d` restores the disabled baseline.
The adapter never globally disables pf. Q-FLUSH belongs to the `contracts` group.

Q-ENABLE writes full stdout/stderr/status to `pf-text-*.json`, with `build`,
`stdout_bytes` and `stderr_bytes` preserving exact per-build bytes (including
non-UTF-8 diagnostics). Raw harness calls and native adapter mutator attempts
are saved before text parsing or an Inconclusive verdict; review those
captures per build against `decode/pftext.rs` before promoting its provisional
acquisition/release templates. Q-REFS writes raw capacities/copied records,
500 acquisition fingerprints and value-reuse counts, and 2000 churn reads with
eight long-lived references including the oldest. Workers acquire bursts of four.
The 2000 reads comprise 1000 with the default 16 spare slots and 500 each with
qualification-only spare 0 and 1. `pf-churn.json` records each sub-run's internal
Retry count, complete/incomplete observations, and `growth_past_copy_capacity` events
(the next size query exceeds the previous copy capacity). This soak is measurement only; spawn latency does not reliably hit the
size/copy window. A Complete missing a continuously held fingerprint still fails.
`pf-injection.json` instead asserts deterministic boundary coverage: with eight
held fingerprints, spare in {0,1,16}, inject each distinct k in
{0, spare-1 when nonnegative, spare, spare+1, spare+2, 2*spare+3}. A one-shot
qualification hook fixes capacity before acquiring k references with ordinary
native -E, journals each immediately and holds them through enumeration. The
adapter records actual first-copy capacity and contents. k < spare must first
Complete; k >= spare must Retry; k > spare must omit the oldest held fingerprint
in the first copy and observe growth past capacity. The final Complete must
contain every held/injected fingerprint. Checked releases and independent reads
follow enumeration, in acquisition order. Incomplete evidence remains Unknown;
failed/unfinished injection writers require group restore before global reset. Production always
uses 16 spares; the override method and portable entry point compile only with
`qualification`, with their absence checked by `r6_no_feature.py`.
Q-X checks X1, X1-anonymous and X2, saves `pf-x-contract.json`, and returns
`assumption_holds` or `contract_violation` (incomplete evidence is Inconclusive).
It alone supports `disable_voids_references`. Q-X-STALE records up to 200
enabled-pf recurrence trials in `pf-x-observations.json`; successful trials always
return `measurement` and support no assumptions. A missing recurrence is a
measurement limit, never evidence that values are unique.
The harness executable remains covered by the complete built/staged manifests;
PF qualification introduces no additional staged executable.

Linux regression commands (all mutate only the current checkout and restore
source bytes) are `python3 crates/scupper-mac/tests/r6_reference_mutations.py`
and `python3 crates/scupper-mac/tests/r6_no_feature.py`. The latter requires the
Darwin Rust target and proves the qualification override API is absent without
features. Neither Linux checks nor a successful cross-lint substitutes for the
native campaigns or establishes a production assumption record.

CI 45050965328 on 723dbda captured identical never-started, disabled info on
24H232 (macos-15) and 25G332 (macos-26), arm64. The primary core fixtures
`pf-info-disabled-24H232.txt` and `pf-info-disabled-25G332.txt` pin that stdout,
including Apple's `dummynet` and `invalid-port` non-policy counters. Enabled
status with Debug but no uptime and unknown counters still fail closed.
All observed read-only pfctl commands exited zero with the exact stderr prefix
`No ALTQ support in kernel\nALTQ related functions disabled\n`.
`decode/pftext.rs` strips this exact prefix once, only for those two builds;
all existing remainder rules still apply. Later mutator captures are pinned in
`decode/pftext.rs`, including the sole-reference row from CI 45079241070.

Original source note: upstream pfctl's
[`print_status` at 855d4e8](https://github.com/openbsd/src/blob/855d4e832803330fc45a64539854bf8d27180600/sbin/pfctl/pfctl_parser.c)
omits uptime when `since` is zero, then prints the Debug column with one of
None/Urgent/Misc/Loud. `pf-info-disabled-source.txt` retains that earlier evidence.
CI 45079241070 measured 49 Q-ENABLE Started captures spanning 119 seconds on
24H232 (about 2.4 s/iteration). Q-ENABLE now has 240 s (50*2.4=120 s,
100% headroom); Q-EEXIST has 180 s using the same conservative 120 s work
allowance (50% headroom). Q-REFS has 900 s: the previous conservative 480 s
work allowance plus 118 injected acquire/release pairs at 0.8 s = 574.4 s;
1.5*574.4=861.6 s fits. Native elapsed_ms records will refine that allowance.
The pf launchd wait is 24 minutes for 22 minutes of cases plus setup/cleanup;
the run step is 24 minutes and the pf dead-man is 30 minutes;
the CI cell is 80 minutes with 46 minutes reserved in the manifest for setup,
export and checks, leaving room for 10% case slack and the 240 s final restore.
Its step ceilings total 41 setup + 24 run + 10 restore + 1 export + 4 checks
= 80 minutes. Deadlines with less
than one whole second left are environment errors; adapter timeouts retain the
actual error instead of becoming text mismatches.

CI 45079241070 also pins the SoleReleased row independently for both builds:
rc 0, empty stdout and exact preamble + `pf disabled\n` stderr. Text is only
an acknowledgement of our exact -X invocation. Qualified matching pre-call
fingerprint and a fresh complete post-read proving its absence are mandatory.
Later pf-info is diagnostic only; isolated qualification additionally requires
Disabled and empty inventory. `pf-last-reference-*.json` is saved before verdict.
Every pf case JSON includes elapsed_ms. Q-REFS resets on exit; incomplete
injection writers defer reset to the journaled group restore.


The `contracts` group runs on both runners, with a 34-minute run step,
33-minute launchd worker budget, and 3360-second independent dead-man. Its
103-minute job reserves setup and final restoration time. It runs Q-ANCHOR,
Q-CONTRACTS (core and anchor verdicts separately), Q-E2E, Q-FLUSH and then
Q-DESCENDANTS, Q-DESC-CLASSES, Q-DESC-BOUNDS, Q-DESC-COUNT, Q-DESC-HIDDEN-D1
and Q-DESC-HIDDEN-D2. All cases use the root-owned harness covered by complete
built/staged hash manifests;
`contract-copy-identities.json` binds the scratch executable to staged wireguard-go.

CI 45355500636 pass-1 evidence is reviewed for 24H232 and 25G332. Both builds
have identical load, show, inventory, missing-anchor/parent and scoped/global
flush text rows. Every accepted operation requires rc 0 and its exact stderr:
show commands require the ALTQ preamble; load requires the warning block,
including its blank line, before ALTQ; flushes require ALTQ followed by the exact
class message (decimal counts for tables and states). Missing-anchor `-sr` and
`-sd` also return rc 0, with ALTQ plus DIOCGETRULES Invalid argument. That result
is distinct from an empty existing ruleset. Extra/unknown lines, missing ALTQ,
unknown builds and incomplete evidence remain errors. The enable/token rows
remain unchanged. Reviewing text does not qualify production enforcement.

`read_anchor` returns `None` for no committed (active) configuration in any
ruleset class (filter/scrub, nat/rdr/binat, tables, dummynet) at or under the
owned path, assuming no other writer changes that subtree during the read.
Empty retained anchors count as absent. Parent presence comes from the kernel
census; complete `-sA` inventories must equal the kernel names with only
the exact name `_pf` removed. Both reviewed builds list `_x` and other
underscore-prefixed names. An omitted kernel-listed `_x` or a listed `_pf`
returns `Unknown`. Missing-parent results must agree in both
inventories and with the root CLI list. An absent owned path must also agree
with the pinned missing-anchor filter result.

Both reviewed rows enable the kernel census and retain
`descendants_reviewed = false`: every kernel-listed child is foreign content,
including hidden names. With a future true row, every exact descendant must
have complete, empty `-sr`, `-sn`, `-sd`, `-sT` and agreeing `-sA` classes.
Paths stay strictly below the owned root plus `/`; depth is bounded at 8 below
the root and count at 64 including that root. Kernel censuses are repeated
after class reads. Existing time/output bounds and the shared deadline apply.
Exceeded bounds, incomplete reads, disagreement and any nonempty descendant
class return Err. `Some(own_policy)` requires the same checks; `Some("")` never
occurs. Empty anchor names can remain until reboot on both builds.

On builds outside the reviewed table, `load_anchor` attempts only byte-exact
canonical Lockdown at the owned `com.apple/scupper` (or qualification
`scupper-qual/scupper`) path, using `pfctl -o none -a PATH -f -`. It returns
`Unknown` regardless of exit status or stderr, including rc 0. Every other
payload/path and every `remove_anchor` is refused before spawning with
`Failed("unsupported pf anchor build")`. On reviewed builds, removal first reads
independently. Complete `None` returns success without any flush, since flushing
a missing anchor creates it. Otherwise it
flushes only the owned path's rules, nat, Tables and dummynet, and succeeds only
after a complete final `None`. An incomplete or foreign first read cannot take
the shortcut. It never flushes descendant paths; a nonempty descendant makes
removal fail. Leave removes configuration, without reclaiming the namespace or
asserting runtime-state absence. ClearIntent requires strict configuration absence:
only `None` clears; even a nonconforming adapter's `Some("")` or `Some(" \n")`
must refuse to clear. All other engine absence branches retain their behavior.

Native loads use `pfctl -o none -a PATH -f -`. Both A (Lockdown) and B goldens
are reviewed expectations re-derived for this mode: source order, address-list
expansion in source order, ICMPv6 names routersol/routeradv/neighbrsol/neighbradv,
implicit TCP `flags S/SA`, and numeric `port = 51820`. The re-derived text equals
the previous proposed text; review metadata records optimizer mode and hashes.
These are not new optimizer-none runner captures. The next native run must
confirm them; Mismatch is always contract_violation, never Inconclusive.
Unsupported builds remain Inconclusive. Journal-authority failures are harness
preconditions and Inconclusive consistently in all three anchor campaigns.

`Paths::qualification` fixes the unhooked `scupper-qual/scupper`. Q-ANCHOR
runs lifecycle iterations, hooked removals and F-all measurements within its
180-second budget. Q-DESCENDANTS runs after Q-FLUSH, with a separate 180-second
budget for optimizer controls, foreign fixtures and descendant measurements.
These limits use the pass-1 lifecycle durations (90.8–96.0 seconds) and observed
roughly 75 ms per captured pfctl call as the sizing evidence; the new split still
requires native timing confirmation. Each case records its measured `elapsed_ms`.
Each control/fixture records observations, always attempts cleanup outside the
case budget using independent adapter deadlines, and records the cleanup result,
including after budget exhaustion or capture errors. Cleanup failure withholds
later users of that shared anchor as Inconclusive with the recorded reason.
At the end, any contract violation wins; otherwise rejected spellings/environment
issues are Inconclusive. Every shared-anchor raw load still requires the original
absence journal.

Optimizer controls load ten destination addresses with `-o basic` and `-o none`,
recording generated tables and source-order expansion. The overlapping TCP
no-state/state fixture records exact text and source order. These unreviewed
text expectations are measurements: mismatches are recorded as Inconclusive,
never contract violations. Reviewed A/B goldens remain violations on mismatch.

Foreign fixtures cover scrub, nat, rdr, binat, nat64, dummynet, an empty persistent
table and a referenced table. None creates a child in the shared anchor. The
fixture artifacts together record exact source, streams/status for every class,
exact adapter error, removal and final read. Load notices are measurements, not reviewed A/B
load-row assertions. Accepted foreign fixtures must yield any Err before removal;
an unknown grammar is still fail-closed. Removal Ok followed by a complete Some or
an explicit foreign-content error is a contract violation. An incomplete final
read is an environment Inconclusive. A clean final read permits later fixtures,
even when removal returned an error. Removal Err is an Inconclusive Leave-coverage finding,
with cleanup failure recorded even if an observation also failed. Every rejected
spelling is recorded and makes the aggregate Inconclusive.

The independent, journaled `scupper-qual/children` subtree measures each spelling
in a uniquely named disposable parent, refused if that namespace already exists:
named-inline, wildcard, nonempty grandchild, direct-path `_x` and `qchild/_x`
loads first, followed by named, quoted underscore and one-line anonymous controls.
Pass-4 CI 45478867692 pins both direct `_x` creation refusals for 24H232 and
25G332: rc 1, empty stdout and exactly LOAD_WARNING + ALTQ + the command-line
underscore refusal. These complete as reviewed rejection measurements only when
the remaining class, inventory and flush evidence completes. Other diagnostics
remain Inconclusive. Fixture parents use a short run token and hexadecimal counter under
`scupper-qual/children`; the longest ordinary target is bounded to 48 bytes.
The original root absence authority and individual target journals are retained.
Reviewed builds never load the multiline anonymous fixture; its pass-3 evidence
is pinned in each build's measurement review (facts 1, 2 and 4 from
`anchor-children-inline-multiline.json`). On an unreviewed build it runs last;
any residue is recorded as a declared restore failure and included in Q-RESTORE's
violation detail, while independent cleanup still runs. Every ancestor inventory
and direct target class read is retained, including the root ruleset inventory. Bounded qualification-only
DIOCGETRULESETS/DIOCGETRULESET reads
are compared with text inventories at every measured level; exact text-only and
kernel-only differences are saved and the union is traversed. Existence disagreement
is also a contract finding, including when both child-name sets are empty. Only
an initial count-query EINVAL means a missing parent; every later error and every other
first-call errno (including ENOENT) stays incomplete. This is the pass-2 Darwin
fact cross-checked by pfctl's rc-0 `Anchor '<path>' not found.` row.
Qualification absence checks also traverse the union before journaling or granting
restore allowances, so kernel-only configured children cannot authorize cleanup.
The absence merge requires a matching named text missing-parent result exactly
when the kernel reports None; an empty present listing cannot substitute for it.
Deep fixture targets use bounded `anchor-target` journal rows under the original
root absence authority; the production adapter path remains exactly two components.
Fixture cleanup skips kernel-proven missing targets and verifies the entire disposable root.
Length-sample cleanup reads only its exact paths; Q-RESTORE verifies the whole tree.
The restore budget counts these distinct targets as well as adapter-anchor rows.
The production ruleset request mirror has compile-time assertions for size 1092,
nr/path/name offsets 0/4/1028, struct and field alignments, field sizes, and
MAXPATHLEN/PF_ANCHOR_NAME_SIZE array lengths 1024/64. Darwin `_IOWR` computes
both ioctl constants from the request size, with assertions for 0xC444443A/B and
the IOCPARM_MASK limit. The mirror is `verified_against` XNU tag
`xnu-11215.81.4`, commit `d4514f0bc1d3f944c22d92e68b646ac3fb40d452`,
`bsd/net/pfvar.h` lines 2018–2022. The exact LF source excerpt is retained in
`scupper-darwin/probe/pfioc-ruleset-xnu-11215.81.4.txt`; its SHA256 is
`fc0aa269811fe1ab2c0ee3cfdf681a0e38d102da1153ceb48e97ea85c4617602`.
The original transcription source is unknown.

The C probe uses `net/pfvar.h` when available and otherwise compiles the labelled
transcription. Both branches assert the layout and ioctl pins. A present SDK
header with missing ioctls or contradictory values fails compilation. The CI
`cc -std=c11 -Wall -Wextra -Werror -v ... 2>&1 | tee ...` pipeline supports
public SDKs that omit this private header. `descendant-abi.json` retains
`pfioc_ruleset.from_sdk_header` and `layout_source`, with `reference_kind`
(`sdk` or `transcription`), separate `reference` and `rust` values for every
compared metric, XNU provenance and architecture. The build script embeds the
SDK version from `xcrun --show-sdk-version`, `/usr/bin/cc --version` and
`$RUSTC -Vv` when the harness is built. The runtime harness never looks up
versions. Unavailable versions are null and do not affect the verdict. Raw
probe commands and output are retained. A transcription is not SDK verification.
`goldens/ruleset-abi.json` is a synthetic portable validator fixture.

The optional KDK check reads `/Library/Developer/KDKs`, records all installed
builds/paths, and selects a KDK whose build equals `kern.osversion` (first path
in sorted order when several match). No directory or no matching build yields
`kdk: absent`; the latter retains the installation list. An unreadable directory,
unreadable selected header, failed compile or incomplete probe yields `failed`.
A compiling KDK probe emits values without pin assertions; `kdk_reference_kind`
is `kdk` and `kdk_reference` holds the independently measured values. A difference
from Rust yields `mismatch` and ContractViolation, including when another step
fails. Complete equality yields `match`. Malformed output and `failed` yield
Inconclusive for the ABI result; `absent` alone is acceptable. The optimizer
controls, foreign fixtures and descendant measurements run regardless of the ABI
result. Their checks retain their own verdicts: any violation wins, followed by
Inconclusive, then AssumptionHolds. Case detail records the groups attempted and
any platform setup failure that prevented them.

The selected header path
`<KDK>/System/Library/Frameworks/Kernel.framework/Headers/net/pfvar.h` and the
corresponding `-I` include directory are unverified on a real KDK. A KDK may omit
this header, and that include directory may shadow SDK system headers. The
compiled probe executes as root and trusts the installed KDK files on a developer
Mac. A native KDK run is still needed to verify this path and include behavior.

`anchors_enumerated` counts distinct existing fixture anchors at or below each
measured fixture parent with a stable complete kernel census. The root,
`scupper-qual` and `scupper-qual/children` are excluded. `anchors_with_children`
counts those paths observed with at least one child in any such census.
`enumeration_complete` records whether the inventory measurements all completed;
a skipped fixture, including the skipped multiline inline fixture on known builds,
sets it to false. Partial counts are retained on failure or a skip. A complete
enumeration requires at least one fixture anchor. Repeated visits count once, and proven
missing paths do not count as existing anchors. These fields do not alter verdicts.

Every discovered path gets class reads before and after each scoped flush.
Paths with any `_`-prefixed component are read but never flushed by the harness.
Configured underscore paths report `unremovable _-anchor content: <path>`.
The reviewed rc-1 refusal is a distinct adapter error,
`pfctl refuses _-anchor modification`, never success. Cleanup
uses an independent 30-second deadline, attempts explicit journaled targets even
if enumeration fails, and retains cleanup failures. A failure withholds later
descendant fixtures. Only this disposable subtree permits recursive harness cleanup;
both native descendant coverage flags remain false.

The supplied pass-2 25G332 facts are pinned in `goldens/25G332/pass2-facts.json`.
Each build's `measurement-review.json` reviews its exact UDP state golden and the
full underscore and one-line anonymous inline rejection command/stdin/rc/stdout/
stderr rows. The 24H232 pin uses the supplied CI 45397408312 attempt 2
evidence; the rejection rows are byte-identical across both builds. Pass-3 multiline
acceptance and residue are reviewed measurements, not rejection rows. Exact reviewed parser rejections are
complete measurements when the remaining inventory/flush evidence completes.
Other failed fixture command rows remain Inconclusive.

After the descendant fixtures, a measurement-only sweep loads one loopback pass
rule at total anchor-path lengths 62, 63, 64, 65 and 66 bytes, both directly
and through a parent containing `anchor "<child>"`. Only the final component is
padded. Fixture parents use `f<four base36 run characters><hex counter>` (for
example `f00003`); time and PID supply the run token, and explicit fixture paths
remain within 48 bytes. Collisions remain possible with a short token and are
rejected by freshness reads. Before loading a length sample, complete class reads
and bracketing kernel censuses must show its target (and nested parent) absent.
On reviewed builds 24H232 and 25G332, absence requires all five rc-0 reads
with empty stdout and the exact pass-4 stderr (CI 45478867692): the ALTQ preamble
followed by `pfctl: DIOCGETRULES: Invalid argument\n` for `-sr`, `-sn` and `-sd`,
`pfctl: Anchor or Ruleset does not exist.\n` for `-sT`, and
`Anchor '<exact path>' not found.\n` for `-sA`. Five ALTQ-only empty reads mean
present-empty. Any mixed set or unpinned text is an environment issue.
A preexisting name or incomplete read skips that sample as an environment issue.
Every parent/target is journaled before loading. Each sample flushes only its
kernel-present target and, in nested mode, parent, then reads each path's classes
once to confirm missing or present-empty status. Only the nested parent's cleanup
read also accepts `-sA` stdout exactly `  <target full path>\n` with ALTQ-only
stderr, because Darwin retains its own emptied child. Empty stdout remains valid;
a different child, extra lines, or any other class content is an environment issue.
Freshness and the child's cleanup read retain the strict empty-stdout rule.
A refused direct load that leaves
its target absent needs no flush; the five exact missing rows complete cleanup.
No sample cleanup walks the shared tree; Q-RESTORE retains whole-tree verification.
Before freshness reads and again before journaling, a 30-second remaining-case
margin gates samples. Falling below the margin stops the sweep and records all
remaining mode/length pairs as skipped measurements, without a violation.
The ten samples add at most 15 names; the reviewed eight-fixture layout has 18
names, giving 34 nodes including ROOT after a full sweep on a fresh machine,
below the 64-node traversal bound. Persistent names from reused machines still
count toward that bound. Nonzero exits, including unknown stderr, are retained as
measurements without contract violations. Capture and cleanup errors remain
explicit environment findings; cleanup failure withholds subsequent samples.
`anchor-children-path-length-{direct,nested}-<length>.json` retains setup/load
status and streams plus cleanup outcome and `elapsed_before_evidence_write_ms`
(freshness, load and cleanup, excluding the sample-row JSON evidence write);
`anchor-children-path-length-summary.json`
and the case detail report successful, failed and incomplete sampled lengths and
the maximum successful length separately for each mode, skipped lengths, and measured
per-sample costs with that same exclusion. This describes the
observed boundary for these samples, without asserting a universal path limit.

Per parent, normalized kernel set K and text set T are compared without ordering.
K minus T produces a contract finding "text inventory incomplete"; T minus K
produces "inventory disagreement". Kernel censuses bracket the text/class read;
enumeration failure or a detected change is Inconclusive. Traversal within the
disposable subtree covers the union of observed text and kernel names, including
incomplete comparisons. Ancestor inventories are compared without traversing
foreign subtrees.
Q-DESCENDANTS is assumption_holds only if every attempted optimizer, foreign-fixture
and descendant measurement completed with no findings (budget-skipped length
samples are listed as measurements); any inventory finding makes
it contract_violation. Neither verdict promotes native descendant coverage.
Persistent empty namespace names are allowed only after complete
configuration-absence reads. Restore deduplicates journal paths, reuses those
post-state reads for completion, and retains each independently established
allowance. A complete read finding foreign content is a configuration-present violation,
including the descendant command/path. Other explicit Failed errors are violations.
"Read incomplete" is reserved for timeout, unknown or truncated observations;
added names for that incomplete path remain unresolved, while new
foreign siblings and removed baseline names remain comparison violations.

Twenty unhooked lifecycle iterations and twenty hooked removals (with states
and after global state flush) remain. Raw harness measurements use journaled
`com.apple/scupper` and sentinel `com.apple/scupper-qual`, without constructing
a production-path adapter. The explicit F-all experiment alone uses `-F all`;
ordinary cleanup uses the four scoped classes. No main ruleset, parent ruleset or pf.conf is changed. Wildcard calls occur only
inside the disposable descendant measurement subtree. Global state flush destroys foreign states
irreversibly; restoration cannot return them. The sentinel persistent table and
narrow rule, and the three ephemeral-port Q-FLUSH passes, remain the previously
recorded harness-only scope deviations. Foreign tokens still withhold destructive
cleanup and record failure.

Q-E2E retains the exact Left method audit, committed incarnation, zero pf
mutations/spawn and a complete owned-process census. Join observes at least
sixty seconds with input-free Lockdown, durable hold, no child generation, no
spawn, no Protected status and no Installed-form Protected candidate, including
candidates that disappear within a tick. Trace lines include the verification
form. Both qualified and unqualified fake firewalls exercise install failure;
a qualified PreTunnel Lockdown candidate may be Protected while hold masks
status. Native collection stubs remain unqualified.
Trace requests include write/create/wait outcomes, returned token/PID and complete
reference reads. AcquireReference is reached only after a reservation is Synced
on both copies or an acquire boundary call occurs. Merely planned but uncommitted
acquisition is environmental and names `join.machine().pending()`. Acquisition-
independent violation checks precede the acquisition environment checks.
Each reservation permits one counted `-E`; matching complete reference reads and
recorded fingerprints precede settlement/release. Unresolved debt remains durable.
Returned tokens are journaled immediately; the effect-to-journal gap still relies
only on runner exclusivity and restoring baseline pf state. Trace overflow is
Inconclusive; production builds do not format or hash qualification traces.

Restoration derives launchd setup and its allowlist from `qual/jobs.rs`, including
`system/net.scupper.qual.r4-contracts`. Tests require every journaled mode to be
restorable. A failed stop/cleanup step is recorded while subsequent independent
steps and journals are attempted. Before each dependent cleanup step, fresh
`launchctl print <service>` evidence must show every journaled service absent,
and journaled writers/groups must be gone across all scopes. Otherwise anchor
cleanup, token release, pf-state restoration and completion are `withheld`,
their journal entries remain pending and restore fails. Independent diagnostics
continue. Exec gates alone never establish this dependency. Each anchor first
receives the same complete configuration-absence check,
so an already-empty or missing anchor is never flushed. Recovery attempts all four
classes even if a census or an earlier flush fails, then requires complete
configuration absence. Census errors remain recorded failures.
The dummynet row is now reviewed on both builds; its failure is therefore a restore
failure rather than the old unreviewed-row Inconclusive note. Post-state comparison
allows only independently proven empty journaled anchor names and their empty
created qualification parent. Any nonempty class, removed baseline anchor or
un-journaled new sibling/name still fails comparison. The second restore must
remain a measured no-op. Production ancestor measurements share native path
constants, and qualification constructors reject the production anchor outside
native unit tests; the source guard also scans the shared suite and trace module.

Q-FLUSH requires known UDP/TCP IPv4/IPv6 loopback and feth tuples immediately
before the adapter call. The supplied 24H232 and 25G332 `-v` grammar is reviewed
for UDP and TCP tuple measurement. UDP permits `SINGLE:NO_TRAFFIC` and
`NO_TRAFFIC:SINGLE`. TCP requires exactly `ESTABLISHED:ESTABLISHED` and
`   [<u32> + <u32>] wscale <0..14>  [<u32> + <u32>] wscale <0..14>`.
Headers use seven spaces before the status. TCP records are ordered header,
sequence, then age/expiry/counters/anchor/rule/flowhash detail; numbers are bounded.
Decimal fields accept leading zeros and flowhash accepts one to eight hexadecimal
digits; observed captures use canonical decimal fields and eight flowhash digits.
Any other variant, unknown line, malformed record, duplicate tuple or truncation
invalidates the whole listing as unsupported, never an empty or absent result.
Fixtures copy both supplied pass-3 listings verbatim, including UDP rows.
Directed tuples remain the verdict keys. The known-flow selector retains the first
matching direction per loopback socket pair. Checking both directions remains
part of the pending `-vv` identity decision; this is weaker presence evidence.
Q-FLUSH separately takes three repeated
`-vv` dumps before deletion and three after attempting UDP reuse on the same
sockets, retaining per-tuple `(id, creatorid)` stability and the post-deletion
observation. Missing/unparsed observations remain explicit. This is measurement
only; it does not promote `-vv` identities into verdicts.
Q-ANCHOR records
state read/parse errors per hooked iteration and in the `-F all` scope check,
continues the remaining lifecycle steps, and aggregates these measurement
issues as Inconclusive. Its repeated socket tuple measures presence, not identity.
A tuple present after Q-FLUSH is likewise Inconclusive because it may recur.
Unknown text, missing tuples, stock skip or unavailable feth is Inconclusive. Accepted TCP sockets are explicitly blocking with a read timeout.
Q-FLUSH attempts anchor and feth cleanup after errors and observation panics.
Interface/address selectors remain raw measurements; selective removal is unqualified.

Q-E2E alone stages the pinned child at `/opt/scupper/wireguard-go`. Any existing
entry, including a dangling symlink, refuses staging. Inspection errors are not
absence. Parents must be root-owned and not group/other-writable; absent parents
are created with protected modes. Write-ahead intents precede mkdir and exclusive
file creation, and successful creations record device/inode identity. The file
uses O_CREAT|O_EXCL with no replacement or rename-over. Cleanup removes only
matching created objects, directories only when empty; unresolved intents and
changed identities are retained as restore issues. The named path-absence precheck
and both executable_id/image_uuid results precede scenario counts. No process-name
or unreadable-identity exceptions are added. Production root, lock, control and
anchor remain refused by qualification constructors. Shared-anchor contamination
gates Q-CONTRACTS-anchor and Join, after core contracts and Left have run.

Run `python3 -I crates/scupper-mac/tests/r7_mutations.py` for portable assertion
mutants. They include listed-empty absence, no flush after a complete first None,
optimizer mode, restore continuation, the contracts job label, golden mismatch
classification, vanished evidence entries, incomplete anchor reads, parse errors,
exclusive child staging, the anchor-only gate, initial missing-anchor EINVAL,
non-aborting state errors and inventory-difference verdicts. Original source bytes
are restored on every exit; evidence is
kept under target/r7-mutants until the required final target cleanup.

Contract verification traces record `verification_kind:Lockdown` or
`verification_kind:Installed(PreTunnel)` / `Installed(Joined)`, followed by
`:verification_protected:true` or `false`. Q-E2E rejects every Installed Protected
candidate, including one masked before the end of a tick; Lockdown Protected
candidates remain distinguishable. Only the first failed stub is eligible for
startup tool/lock/storage environment classification; a later failure cannot hide
an earlier install refusal or subsequent contract checks.

Restore samples each journaled launchd service up to five times within a
five-second settle window and the caller deadline, saving every status. Only the
shared complete exit-113 predicate establishes absence. Native pass-2 review must
record the observed statuses, including whether 113 was reached after settling.
Anchor snapshot completion requires the same campaign quiescence fence as pf
group/state completion. Incomplete or out-of-bounds descendant inventory records
a per-entry restore failure and does not skip later journaled anchors.

Pass-3 review: TCP `-v` is pinned for both builds under the restrictions above.
Descendant coverage remains unreviewed on both builds. Multiline `_N` content is
visible but pfctl cannot modify it; foreign inline content in the owned anchor
cannot be removed through the adapter's currently qualified operations. Absolute-call
reachability of an orphan `_N` remains unmeasured.

Core process contracts allow at most three sweeps, one second apart, within the
original call deadline. Only Incomplete with a named foreign pid is retryable;
own-pid, spawned scratch-child, unnamed and final failures remain violations.
Every failed attempt is retained in the core verdict detail. Complete own records are checked field by
field. Kill confirmation retries every Incomplete, including own-pid and unnamed
failures, until its original overall deadline. Image-transition traces include
listed and re-looked-up `(name, ppid, pgid)`.

`Q-DESC-CLASSES` exercises table objects with addresses, persistent tables with
zero addresses, dummynet, nat and rdr through the recursive descendant absence
measurement. Each mandatory class runs directly and below an empty intermediate
anchor. The mixed control removes either class separately before removing both;
the doubled path is interpreted literally. An anonymous inline translation is optional:
only a complete nonzero setup exit is a refusal measurement. A refused mandatory
setup or an unrelated adapter error makes the case inconclusive. Observed absence
with verified content is a contract violation and takes precedence over environment
failures elsewhere.

`Q-DESC-BOUNDS` records depth eight/nine and a budget injected after eight
successful adapter calls, including reads of a descendant. `Q-DESC-COUNT` records
exactly two Count reads: last-accepted at 64 total anchors is `Ok(None)` and
first-rejected at 65 is `Err(Failed("descendant bound exceeded"))`. Traversal stops
at the first excess anchor (`count > 64`); a 66-anchor read adds no bound proof.
The read anchor is depth zero and counts as the first anchor. The ordinary case
deadline is never credited as injected exhaustion. For the two-component owned
anchor `com.apple/scupper`, the ten-component inventory grammar is the effective
depth bound: depth eight reads absent, while the depth-nine child's eleven-component
name is rejected before the recursion guard. The guard remains defence in depth.
The Depth row requires exactly `Err(Unknown)` at its first-rejected read, together
with the actual failing `-sA` call at depth eight and its raw eleven-component child
output. This grammar rejection counts as the depth proof. Other errors are
inconclusive; reading absent at depth nine is a violation. Unit tests cover both
the effective grammar bound and the isolated recursion guard.

The class case has a three-minute budget; Count has its own four-minute case.
Depth and Budget share a 90-second case (two manifest minutes). Depth reserves
30 seconds for observation and 15 for cleanup; Budget reserves 15 + 10 seconds.
Their complete slots total 70 seconds. Count reserves 150 seconds for observation
and 60 seconds for cleanup, a 210-second slot within its 240-second case. These
allowances use pass 8 (CI 46633403878): Count setup took 22.7–24.6 seconds,
last-accepted reads 34.8–36.7 seconds, first-rejected reads 30.7 seconds, and
cleanup 35.5–35.8 seconds. Depth setup and reads took 5.4 + 5.0 + 4.7 seconds;
Budget took about 5.7 seconds total. The larger observation reserves allow
roughly twice those observed setup/read times. Each complete reservation is checked
against the remaining case budget before naming, journaling or fixture setup;
insufficient capacity skips that sample as inconclusive. The class campaign retains
its 150-second observation window and separate 30-second cleanup reserve. These are bounded allowances;
runner measurements must establish whether they suffice. Short run-unique fixture
anchors share a dedicated namespace;
every path is checked against the 63-byte loader limit and journaled before
mutation. Cleanup has an independent deadline, attempts every recorded path and
verifies all classes, allowing retained empty child listings. A failed census or
token recheck still triggers best-effort flushes or parent reloads for all journaled
paths inside the subtree, while recording cleanup as incomplete. Anonymous children
are replaced by reloading their parent; a parent flush alone does not establish
absence. Restoration checks the isolated boundary fixtures class by class,
with an independent bounded census, because their empty names may outlive the
experiment. This does not grant a production absence decision.

The per-control `desc-classes-*.json`, `desc-bounds-*.json` and `desc-count-*.json`
records contain the fixture path, class, depth, exact calls with raw exit/stdout/stderr, adapter results,
cleanup results and measured setup, traversal and cleanup durations in
`phase_durations_ms`. Setup includes freshness and fixture transitions; traversal
sums the recursive read durations. Separate `restore-timing-*.json` records measure
total restore cost, cleanup with snapshot, verification, the shared budget and
remaining time. They also record `verification_anchors_read`,
`verification_anchors_not_reached`, and `verification_reads_not_started`.
Anchor counts are distinct names per scope with at least one command started,
or with deadline-rejected commands and none started, respectively. Partially read
anchors count as reached but still cannot prove absence. `restored-anchor-reads`
retains these name sets and reports "restore budget exhausted before N reads".
N counts attempted pfctl verification commands rejected by the deadline before
spawning, not anchors or all class commands that would have followed. Both
control and adapter anchor proofs stop after their first rejected command at
an anchor; repeated proof visits or scopes can count that anchor again.
A started command that later times out does not increment N. Only a
budget rejection in a control namespace's own proof withholds its name from
post-state comparison; other proof failures preserve any namespace mismatch.
Q-RESTORE preserves the budget detail alongside any state mismatch.
Pass 9 retained 208 empty anchors. On the slower runner, cleanup/snapshot took
129.592 s and verification took 110.515 s (about 0.55 s per anchor).
The 600-second cap gives at least 50% headroom over both the measured 240.107 s
and the estimate 129.592 + 208 × 0.55 = 243.992 s. Native timing remains evidence
to review on each runner. Their aggregate control files are
`desc-classes.json`, `desc-bounds.json` and `desc-count.json`. The two production
descendant review flags remain false. These cases exercise the shared recursive
read through the qualification IO adapter; production IO inventory completeness is covered separately
by the anchor protocol evidence.

Foreign writers are assumed quiescent during Leave. Enumeration is not a
snapshot; repeated scans only mitigate concurrent changes.

The `native-undo-quiescence-always-true` mutant exercises the portable journal
undo combinator. The macOS closure that supplies job-absence evidence is covered
by the artifact source guard; that native closure is not executed by the portable
mutation test. The journal test removes its temporary directory during unwinding.
Dead-man arming retains only the last launchd poll status and writes it after
polling, avoiding one new evidence file per poll.

Q-DESC-HIDDEN-D1 and Q-DESC-HIDDEN-D2 are independent four- and five-minute
measurement cases with twelve routes each, each sample in a fresh `FixtureNames`
subtree. D1 measures children below `<fx>`; D2 measures below `<fx>/x` and
retains an empty named child beneath `x`. The original nine routes target `_pf`.
Three additional table-add routes target `_x` (`table-add-x`), `_pf/_pf`
(`table-add-nested`) and `_pf/c` (`table-add-visible`). The `_x` route agrees
with the CLI inventory and reaches foreign-content rejection: the production
read remains Err, and the recursive measurement rejects its populated table.
All table-add routes use
`-t q -T add 192.0.2.9`.

The timing model retains the original 15-second sample allowance and adds five
seconds for each ancestor beyond the immediate parent: two text inventories,
one kernel census and durable evidence writes. D1 reserves 10 × 15 + 2 × 20
= 190 seconds within a 210-second observation window. D2 reserves 10 × 20 +
2 × 25 = 250 seconds within 270 seconds. Each keeps thirty seconds for final
cleanup: 210 + 30 = 240 and 270 + 30 = 300 seconds. Per-row `duration_ms`
measures freshness, setup, inventories, both reads and cleanup; the row records
`reserved_sample_seconds` for comparison on the next native run. These are
bounded allowances, pending native timing confirmation.

The contracts cases total 32 minutes; one minute of completion margin gives
the 33-minute worker and another minute gives the 34-minute run step. The job
limit is 103 minutes (41 setup + 34 run + 22 restore + 1 export + 4 checks
= 102 minutes of step ceilings). Every setup and artifact step has an explicit
ceiling, and the timing test sums applicable steps for every matrix group.
Other job limits are 80 minutes for pf and 75 minutes for the remaining groups.
The restore step covers two 600-second calls with two minutes of margin.
Only contracts may arm the dead-man for 56 minutes (3360 seconds), exceeding
34 run + 2 × 10 final restore + 1 reserve = 55 minutes. Setup plus export and
checks reserve 46 minutes, so the 103-minute job exceeds 56 + 46 = 102 minutes.
Other groups retain the 30-minute arming maximum. Slow or incomplete native
observations can still end Inconclusive.
The six new samples retain at most 22 fixture paths plus six namespaces. The
existing restore model gives 129.592 + (208 + 28) × 0.55 = 259.392 seconds;
the unchanged 600-second cap retains more than 50% headroom.
Both cases attempt optimizer-none direct loads of filter, table, NAT and dummynet
content, table creation with `-T add`, inline `anchor "_pf"` filter/table/NAT
loads, and inline `nat-anchor "_pf"` NAT syntax. Syntax rejection is retained
as a measurement. Each call records its command, stdin, rc, stdout, stderr,
timeout and truncation status. `desc-hidden-d1.json` / `desc-hidden-d2.json`
and the individual `desc-hidden-d1-NN.json` / `desc-hidden-d2-NN.json` rows
retain the observations, updated after each sample.

Before each attempt, direct `-sr`, `-sn`, `-sT`, `-sA`, `-sd` and `-t q -T show`
rows capture a missing target beneath an existing empty fixture. Kernel checks
confirm the missing target; the immediate hidden parent may also be absent for
a nested route, since the table-add attempt creates its ancestors implicitly. After every attempt, the case
records every ancestor from the fixture root through the immediate parent,
with text inventories (`-sA` and `-sA -v`), kernel enumeration with cap 256,
and explicit kernel/text membership results for the next path component.
Unknown membership is null. It also retains all six direct reads, and `pfanchor::read` at the
fixture root. The production read uses `qualified` and the real REVIEWS; the
second read uses qualification-only recursion with the same CLI/kernel agreement.
Accepted inline content is also measured after flushing its parent's filter
and translation references, with direct reads establishing what remains.

A complete direct read showing populated hidden content together with
`Ok(None)` from either the production read (real REVIEWS, descendants flag
false) or the measurement-only recursive read is ContractViolation. Direct
population includes `-sr`, `-sn`, `-sT`, `-sd`, `-t q -T show` addresses and
`-sA` children of the target path. The finding records both read results and
identifies the absent mode, exact path, class, route and phase. Any such finding
retains precedence over later incomplete observations or cleanup failures. AssumptionHolds requires every
route at its depth to be completely refused, complete population observations
and verified cleanup. Accepted routes without a demonstrated absence finding,
uncertain population, incomplete calls and deadlines are Inconclusive. The
artifact checker rejects any weaker verdict when the rows or a true finding
support a violation. Missing aggregate evidence is invalid unless the case
has zero iterations, no command evidence, and an explicit environment-failure
reason produced before fixture mutation. No native result for these cases
has been recorded in this change.

The observation windows above retain the final thirty seconds for cleanup.
Every implicit ancestor and target is journaled before modification. Shared
control cleanup replaces each exact hidden child or child below `_pf` through
its immediate parent with empty filter, NAT and dummynet syntax and attempts `-T kill` for
`q`; parent class flushes and direct reads then verify removal. Refused cleanup
syntax remains in raw evidence. Any remaining content fails cleanup and stops
all further routes in the case. A failure in D1 also blocks D2 before fixture
creation. `desc-hidden-cleanup-failure.json` retains the failed path and reason,
which Q-RESTORE reports even if its retry removes the residue. The case is
Inconclusive unless a supported violation was already observed. Q-RESTORE
retries journaled fixture subtrees and includes every explicit target in its
class checks even when kernel enumeration omits that target. The portable test
`hidden_pf_child_is_not_seen_by_text_inventory` documents the present text
inventory gap at both depths with recursion enabled and disabled, without
changing the adapter, engine, or `descendants_reviewed = false`.

## Measurement limits

Measurement pins cover 24H232 and 25G332. Both builds enable the production
read-only kernel child census, including hidden underscore names, while keeping
descendant coverage disabled. `None` means no committed (active) configuration
in any ruleset class (filter/scrub, nat/rdr/binat, tables, dummynet) at or under
the owned path, assuming no other writer changes that subtree during the read.
Empty retained anchors count as absent. Uncommitted transaction rulesets and
inactive tables, and runtime states/source-tracking nodes, are not covered.
Repeated kernel censuses are a bounded mitigation for concurrent change, not a
snapshot. These limits do not establish additional native measurements.

Q-DESCENDANTS retains findings for every parent, including `""`, `scupper-qual`
and `scupper-qual/children`. Attribute each finding by its recorded parent before
using it as evidence about the disposable subtree. pfctl hides reserved `_pf`
anchors at every level and root names beginning with `_` without `-v`; a stable
kernel-only ancestor name can therefore produce a ContractViolation independently
of the disposable subtree. That conservative verdict remains intentional.

The deep missing-parent text `Anchor '<full -a path>' not found.` is inferred
from pfctl's formatting; the observed diagnostic covers only
`Anchor 'scupper-qual' not found.`. The full deep-path diagnostic requires native
confirmation. An unexpected diagnostic remains unpinned and Inconclusive.

Expected outcomes depend on the measurements that have been reviewed:

- Q-FLUSH TCP `ESTABLISHED:ESTABLISHED` is reviewed through each build's
  `measurement-review.json` and `states-v-tcp.txt`; absence of a TCP pin no
  longer forces an Inconclusive result.
- Reviewed builds skip multiline anonymous inline loading and report the skip.
  Unreviewed multiline rejection remains unpinned and Inconclusive; cleanup
  failure is declared and surfaced in Q-RESTORE.
- Direct `_x` and `qchild/_x` refusals are pinned by CI 45478867692. Those exact
  rejections do not force Inconclusive when all remaining measurements complete.
  Accepted foreign underscore content cannot be removed through the adapter's
  currently qualified operations and still fails restoration.
- Q-ANCHOR is Inconclusive if any global UDP record falls outside
  `SINGLE:NO_TRAFFIC` / `NO_TRAFFIC:SINGLE`, including `MULTIPLE:MULTIPLE`.

Tuples establish presence, not kernel identity. Hooked Q-ANCHOR iterations reuse
one socket pair. Q-FLUSH selects the first matching directed tuple per loopback
pair; measuring both directions remains part of the pending `-vv` identity
decision. Recurring tuples after a flush are Inconclusive.

Child staging validates root-owned, non-writable parents before path identity
checks and unlinking. The residual root-only path replacement race remains
outside the non-root interference contract. Process kill confirmation retries all
Incomplete observations to its original deadline, including pid-less churn;
the separate bounded process-contract retry excludes this process and its spawned
scratch children.

The portable probe test selects the missing-header branch in a copy of the header
without redefining compiler builtins. Apple compiler execution still requires the
macOS CI job. The portable undo mutant exercises its combinator; the native job
absence closure has a source guard and requires macOS execution for runtime
coverage.


### Q-UAPI

The existing `child` worker runs these cases after Q-CHILD part 1. The adapter
opens one path connection per operation, verifies `LOCAL_PEERPID`, rechecks the
recorded child start and exec version, then writes. There is no connection cache
or adapter retry. `LOCAL_PEERPID` describes XNU's `last_pid`, rather than exclusive
ownership; the trusted pinned child is the accepted boundary.

Qualification material is supplied only by `with_uapi_material`, beside
`with_pins`. Production UAPI calls return `uapi material: no install record before
5a3`. Neither `Config`, `InstallRecord`, nor the non-secret generation marker
contains key material. The harness generates ephemeral private and peer bytes
in memory, clamps the private key, uses a loopback endpoint at an unused port,
and installs no routes or keepalive traffic.

`uapi-stub.c` is compiled into fixed-mode helpers and staged beside the harness.
They keep fd 3 open. A qualification-only environment entry selects a counts-file
path; production `SPAWN_ENV` and `UTUN_ENV` stay fixed. The foreign helper is owned
by the harness, outside the adapter's child records. Observations contain only
booleans, counts, timings and allowlisted static labels. Each reply failure records socket closure and an
elapsed time no greater than the shared deadline plus 300 ms.

| Case | Oracle |
| --- | --- |
| Q-UAPI-READ-INPUT | Read one byte then stop reading: error, one byte received, closure, bounded time. |
| Q-UAPI-FIRST-LINE | Pause after `errno=0` line: error, closure, bounded time. |
| Q-UAPI-BEFORE-REPLY | Pause before reply: error, closure, bounded time. |
| Q-UAPI-ERRNO | Terminal `errno=1` is an error; connection closes. |
| Q-UAPI-MALFORMED | Invalid reply is an error; connection closes. |
| Q-UAPI-OVERSIZE | Reply reaches the byte cap: error and closure. |
| Q-UAPI-TRUNCATED | Close after the first errno line: error and closure. |
| Q-UAPI-NEVER | No reply: error and closure within the deadline. |
| Q-UAPI-SLOWLORIS | One byte per 400 ms cannot extend the shared deadline. |
| Q-UAPI-FOREIGN-A | Real wireguard-go readiness fails at a live foreign socket; the socket inode survives and the foreign helper receives zero bytes. Its startup liveness probe is counted. |
| Q-UAPI-FOREIGN-B | Atomically replace the path after spawn: peer-pid refusal, live held child, zero bytes, closure. |
| Q-UAPI-STALE | Atomically replace with a stale socket: `uapi:connect` fails with ECONNREFUSED. |
| Q-UAPI-ROUNDTRIP | Real set/get returns `Some(Uapi(7))`; changed intent on the same child returns `Ok(None)`. |
| Q-UAPI-GENERATION | Wrong generation fails before connecting. |
| Q-UAPI-NO-MATERIAL | Configure and read fail before connecting. |
| Q-UAPI-REEXEC | Same child execs again while retaining its listener: `uapi:child-recheck` rejects the version before writing. |
| Q-UAPI-MODES | Writable directory and multiply linked socket both fail before connecting. Directory permissions are journaled before mutation and restored only for the recorded vnode. |
| Q-UAPI-NO-REUSE | Two explicit qualification calls after timeouts produce two separate, closed connections. Engine recovery separately proves a new child generation. |
| Q-UAPI-ROAMING | A deterministic pinned-format get reply accepts a changed endpoint after handshake/receive activity. No external traffic is needed. |
| Q-UAPI-SECRET-HYGIENE | Real roundtrip succeeds and no private-key representation reaches the trace. |
| Q-UAPI-FOREIGN-B-READ | Read against the substituted foreign listener: peer-pid refusal, live child, zero bytes, closure. |
| Q-UAPI-ERRNO-READ | A get answered with errno 1 returns an error and closes. |
| Q-UAPI-OVERSIZE-READ | Get reply above 16 KiB returns an error and closes. |
| Q-UAPI-TRUNCATED-READ | Incomplete get reply returns an error and closes. |
| Q-UAPI-REEXEC-READ | Read refuses at child version recheck, with zero bytes and closure. |

The pinned f333402 `IpcGetOperation` omits `listen_port` at zero. Readback
accepts this for intent zero; a nonzero intent requires an explicit equal port.
ROUNDTRIP records `listen_port_present`. Portable metadata checks separately
require every directory/socket clause, including owner and file type.
A measurement failure records only an allowlisted step, never error text.

After writing evidence the worker scans its output tree in-process for the
private key as lowercase hex, uppercase hex, base64 and raw bytes. A hit fails
the run. Final `uapi-secret-scan.json` must say `secret_scan=clean`.
`uapi_artifacts.py` recomputes all verdicts, requires complete unique rows and
rejects non-scalar evidence. The controller prints one `Q-UAPI-<case> pass|fail`
summary per case.

The nine additional native mutations run in `child-mutants`:

| Mutation | Required failing case |
| --- | --- |
| Omit only the peer-pid comparison | Q-UAPI-FOREIGN-B |
| Skip child start/version recheck | Q-UAPI-REEXEC |
| Skip authentication on reads only | Q-UAPI-FOREIGN-B-READ |
| Accept nonzero errno | Q-UAPI-ERRNO |
| Complete a truncated reply at EOF | Q-UAPI-TRUNCATED |
| Retain and reuse a timed-out connection | Q-UAPI-NO-REUSE |
| Trace the set frame | Q-UAPI-SECRET-HYGIENE |
| Skip directory/socket metadata checks | Q-UAPI-MODES |
| Compare the endpoint after a handshake | Q-UAPI-ROAMING |

The campaign requires a contract-violation result from each named case and then
runs the byte-for-byte restored baseline. A missing observation or environment
failure cannot kill a mutation. Mutation recovery uses the child group arm ceiling
(3,900 seconds), covering the 1,500-second worker plus capture and restoration.


Q-CHILD part 2 adds I–P, P-CORRUPT, OWNED-LIVE, ERROR and RESTORE in the
existing child cell. Inventory reads only journal names plus in-memory spawn
history. The adapter owns `Paths.root/utun-names`, a root-owned 0600 file whose
first line is `scupper-utun-names 1`, followed by one `utun<digits>` per line.
Duplicate names, invalid lines, unknown versions and unsafe or unreadable files
withhold inventory with `artifact names: journal unreadable`; cleanup refuses.
ENOENT is empty because earlier helper versions created no native child sockets;
a deleted journal can leave only stale sockets, which refuse connections and
which wireguard-go removes on the next start at that name. The module documents
this boundary. No snapshot origin proof or Platform signature change remains.

Spawn makes the name durable before posix_spawn using a 0600 temporary file,
file fsync, rename and directory fsync. Failure closes the unshared utun and
creates no child. A name is removed only after a fresh absent classification
while no held utun has that name. A failed rewrite retains the in-memory name
for another check. Spawn history also remains available after release.

I checks real SIGKILL, ECONNREFUSED, inventory after release, cleanup and a fresh
empty read. J installs a foreign listener by atomic rename after termination and
requires refusal, inode retention and zero received bytes. K keeps four unrelated
entries unchanged. L checks a symlink, file and directory at the recorded name.
M changes the stale socket inode through a hook immediately before unlink and
requires the specific vnode-change error and preservation of its replacement.
OWNED-LIVE requires the owned-child sequencing error. ERROR checks both extra
links and an injected own-path metadata read failure. O requires real utun name
reuse, UAPI refusal of the stale socket, replacement by wireguard-go startup and
an authenticated read from the new child.

P interrupts the helper-side spawn flow after a real wireguard-go is ready,
SIGKILLs and reaps it, then drops and re-creates the adapter on the same root.
The journal supplies its stale socket name; inventory lists it, cleanup removes
it, a fresh inventory is Complete(empty), and the journal drops the name.
P-CORRUPT corrupts the journal before reconstruction: inventory must be Incomplete
with the journal reason, cleanup must refuse, and the stale vnode must survive.
`artifact-journal-after-spawn` moves the write past the interruption and P detects
the missing name after restart. `artifact-corrupt-empty` suppresses journal read
errors and P-CORRUPT detects the false complete empty inventory. The existing
`artifact-forget-release` still requires I to expose an omitted stale socket.

N is **adapter cleanup in engine order**: StopChild-equivalent termination and
the shared two-enumeration process sweep, cleanup_artifacts, remove_anchor,
release_utun, then a fresh Complete(empty) inventory. Its trace must show this
order. Interface linger is recorded for up to two seconds; disappearance is not
an oracle. This case uses implemented native methods only. Full native Leave
waits for native routes and DNS in a later round.

The mutation cell has 29 edits plus the restored baseline, a 110-minute campaign
step and a 179-minute job ceiling. Per-experiment timing JSON includes build,
preflight, arm, assertions and restore; `campaign-timing.json` measures the whole
campaign. The child controller writes `child-timing.json`, and the worker records
`wall_seconds` in its worker record. Actual
macOS durations require macOS execution; Linux cross-checks do not measure them.

Every direct fixture path is registered by `r4-wireguard-path` before creation,
including the expected child socket, temporary listeners, hard links and foreign
stub paths. RESTORE starts a separate worker with six fixtures, kills its job,
requires the group to disappear while the fixtures remain, then runs the same
path cleanup twice. A symlink target outside the runtime directory must survive.
Restore removes only direct journaled fixtures and empty fixture directories.
The runner's independently armed restore also consumes these intents after an
unexpected child-worker exit.

### Recorded socket names and operator recovery

Cleanup first checks whether the helper holds the utun. Held names belong to
scupper, and cleanup runs after StopChild. An unheld name with an existing
interface belongs to its current owner: inventory does not inspect or list the
path, cleanup does not probe or remove it, and the journal name is pruned. With
no interface, a refused socket is accepted as stale, including a foreign socket
bound before listen. Before unlink, interface presence and dev/ino are checked
again. Every recorded name is classified; each blocked name and its reason is
traced, and stale sockets are cleaned even when another name blocks completion.

An `owned child still listening` reason requires completing child stop/reap.
For `foreign process listening at recorded name` without an interface, identify
the listener with `sudo lsof -U /var/run/wireguard/utunN.sock`, stop that process,
and retry. Never unlink its socket to stop it. Symlink, regular file, directory,
wrong owner, extra links, unsafe directory metadata, changed vnode and probe or
identity/metadata errors require inspecting the named path and directory,
correcting the reported condition, then retrying. Retry timeouts with a fresh
deadline; inspect persistent failures. `artifact names: journal write failed`
requires fixing disk space, permissions or I/O before retrying.

For `artifact names: journal unreadable`, inspect `Paths.root/utun-names`, its
owner and mode. After inspection, delete a corrupt journal and retry. ENOENT is
the empty set: deleting the journal loses discovery of stale sockets at released
names; wireguard-go removes its stale path when next started on that name.
The helper still tracks names from its current spawn history.

A root writer can replace a socket in the small window between the last
interface/vnode checks and unlink. macOS has no unlinkat by fd/vnode. The bounded
consequence is loss of that socket and its wireguard-go exiting; holding the utun
through Leave cleanup prevents another process allocating that interface name.

Q-CHILD-BUSY measures a bound, non-listening foreign socket without an interface
as stale and removable. With a real foreign utun, both a bound-only socket and
a full accept queue remain unlisted, unprobed, unremoved and pruned from the
journal. It also creates an interface between classification and unlink.
Q-CHILD-ALL places two blocked names before a stale name; both blocked classes
must be traced and the stale path removed. Q-CHILD-L includes a symlink to a
stale socket. RESTORE checks interface-present, live and wrong-type refusals
before removing a stale socket without an interface.

The child mutation controller has an eight-minute run timeout per experiment;
its finally block still restores fixtures on timeout. Inspect
`campaign-timing.json` and individual timing JSON on the first macOS CI pass to
confirm that 30 experiments fit the 110-minute step and 179-minute job.
