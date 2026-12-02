# scupper design (Release 1, with R2+ extension points)

Status: accepted, 2026-11-08. This is the authoritative design for the Rust
implementation. Each significant decision has an ADR in [`adr/`](adr/), which
gives the context and the alternatives considered. Background on v1 is in
`BINARY-FUNCTIONALITY.md`, `CODE-WALKTHROUGH.md` and `CONCEPTS.md`.

Addresses: `10.99.0.0/24`, `fd00:99::/64` (client tunnel) and `10.2.0.0/24`
(provider tunnel side) are private. Every public address in this document is
from a documentation range (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`).

Contents

1. Overview, scope, threat model
2. Invariants and safety arguments
3. Topology and state ownership
4. Process model, workspace, dependencies
5. Rulesets, routes, sysctls
6. Exit health and the failover state machine
7. Watch and repair loop
8. Configuration
9. DNS forwarder
10. Control plane and API authentication
11. CLI
12. Health model, verdicts, exit codes
13. Events, metrics, alerts, heartbeat
14. Mac client
15. Install, boot, upgrades, migration, rebuild
16. R2+ extension points (including high availability)
17. Testing
18. Failure modes
19. Milestones
20. Verification tasks
21. ADR index

---

## 1. Overview, scope, threat model

scupper is a **fail-closed VPN gateway**. Clients (in R1, one Mac) join the
gateway over WireGuard. The gateway forwards their traffic into one of
several WireGuard VPN exits (in R1, one provider: Proton), or not at all.

```
Mac ──WireGuard──▶ gateway host ──WireGuard──▶ VPN provider exit ──▶ internet
10.99.0.2          10.99.0.1 (client side)      10.2.0.2 (exit side)
                   eth0 198.51.100.7 (uplink, carries only encrypted UDP for clients)
```

The one big structural decision (ADR 0001): **from milestone 2 the plaintext
data path lives in a dedicated network namespace `scupper` that contains no
uplink.** Its only interfaces are `lo`, the client tunnel `wg0` and the exit
tunnels `ex-*`. WireGuard interfaces are created in the host namespace and
then moved, so their encrypted UDP sockets stay on the host uplink while the
decrypted packets exist only inside the namespace. The kill switch is the
topology itself; nftables inside the namespace is a second, independent
layer. Milestone 1 is a pure Rust port of v1 in the v1 (host) layout, built and
tested in a lab only, to prove the port before the layout changes; the first
deployment is milestone 2 on a freshly built host.

### Threat model

| In scope | Out of scope |
|---|---|
| Hostile or buggy clients (spoofing, scanning, client-to-client) | A compromised kernel |
| Failed, flapping or misbehaving VPN exits; provider-side traffic toward the gateway | A hostile administrator with root or `CAP_NET_ADMIN` on the gateway (can remove any software firewall) |
| Crashes, hangs and partial failures of scupper's own processes | Traffic analysis of the encrypted tunnels |
| Other system daemons changing shared state (networkd, unattended-upgrades, `nftables.service`, ufw) | Compromise of the VPN provider |
| Partial or interrupted config changes, reboots, disk full, clock steps | Apple or macOS changing pf semantics without notice (tested, not prevented) |
| Browser-based attacks against the gateway API from the Mac (CSRF, DNS rebinding) | |
| Hostile local networks for the Mac (spoofed routers, captive portals) | |

**Dedicated appliance assumption (R1).** The gateway host runs no container
runtime, no other router and no other VPN. scupper does not depend on host
networking state, but the leak suite and support statement only cover this
configuration.

**Gateway-own traffic.** SSH, package updates, NTP, the gateway's own DNS,
WireGuard transport (encrypted UDP), alert delivery and the external
heartbeat legitimately use the host uplink, as in v1. None of it carries
client plaintext, and no host service may proxy for clients.

### Requirement statements refined by this design

| Requirement | Statement as designed |
|---|---|
| Boot protection ("fail closed at boot before any process starts") | **No client-capable path exists until protection is verified.** A process has to install the rules; before `scupper boot` runs there is no namespace, so no client path at all. Every prefix of the boot procedure is closed (§15). |
| DNS forcing (§3 of the requirements) | **Plain DNS is forced, DoT is blocked, DoH is not controllable.** All client UDP/TCP port 53 to any destination is redirected to the gateway forwarder; TCP and UDP 853 are rejected so clients fall back to port 53 at once; DNS over HTTPS on 443 is indistinguishable from HTTPS and still leaves only through the VPN (I1). |
| Mac protection | On qualified configurations, the effective pf policy blocks traffic outside the documented exceptions (§14). Checks target 1 s/5 s while the helper runs; detection and recovery have no guaranteed maximum duration, and transient changes or admitted states may escape detection. Boot before helper enforcement is unprotected. Stale observations yield `Unknown`; status shows the last full verification time. V-05 measures gap distributions, never a bound. R2 re-evaluates a Network Extension backend (§19, D-2). |
| Multi-gateway in R1 | Data model and config only: several gateways and a shared client-facing identity are expressible; R1 validation accepts exactly one active gateway (§16). |

---

## 2. Invariants and safety arguments

| ID | Invariant |
|---|---|
| I1 | **VPN or nothing.** Client traffic leaves via a configured VPN exit or not at all. No bypass on the gateway: no split tunnel, no override. (A future Mac captive-portal helper is the only exception, explicit, short-lived and Mac-side.) |
| I2 | **Kernel-enforced.** The kill switch is kernel state (topology, routes, nftables). A scupper process dying, hanging or crashing never opens a path. No client-capable path exists until protection is verified. |
| I3 | **Truthful health.** `check`, status, metrics and the heartbeat report OK only for states actually verified. Every piece of state shared with another daemon has an owner or a watcher. |
| I4 | **Repairs only tighten or restore.** Automatic actions never loosen policy. Loosening happens only through a committed config version. |
| I5 | **Privacy.** No destination, domain or DNS-query logging by default; no type in events or metrics can carry one. |
| I6 | **Secrets stay local.** Provider and gateway private keys never leave root-only files on the machine that uses them: never in config, API, logs, bundles or sync traffic. (R2 HA option (a) is a documented, deliberate exception for one key, §16.) |
| I7 | **Isolation by default.** Clients cannot reach each other or gateway services other than DNS, the API and rate-limited ping. Exits cannot open flows toward clients or the gateway. |

### Topology lemma T (R1 layout, M2 onward)

> In netns `scupper` every non-loopback interface is a WireGuard interface
> listed in the applied config. A packet leaving such an interface is
> encrypted to a peer whose AllowedIPs cover its destination. Client peers
> have host prefixes only (validation rejects default routes); exit peers
> are VPN servers. **So any packet leaving the namespace goes to a client or
> into a VPN tunnel. Nothing else can carry it out.**

T depends only on (a) the set of links in the namespace and (b) peer
AllowedIPs. Both are owned by scupper, invisible to host daemons, and
verified by `check` (stage 1). Foreign links are detected and set down.

T holds only while the link set is as configured. A foreign link added by
root (out of scope as an attacker, in scope as a mistake) can carry packets
out, including through a tc `mirred` action that acts below nftables and
independently of forwarding, until it is detected. Foreign links and tc
hooks are therefore acted on in the first tick that sees them (no
debounce): link down first, then hook removal, then verification (§7).

### Safety argument per invariant

Phases: **S** steady state, **F** failover, **A** apply, **B** boot,
**D** daemon (scupperd or edge) dead or hung, **P** partial failure.

**I1 VPN or nothing**
- S: T rules out the uplink. `forward` accepts only client→exit and the
  directional exit→client return; client→client is dropped.
- F: one `ip route replace` per family, each atomic. Before: old exit; after:
  new exit or `unreachable`. The route writer only accepts
  `RouteTarget::{Exit(ExitIfname), Unreachable}`; the ruleset is not touched.
- A: `nft -f` (flush + full table) is one kernel transaction. Even with no
  ruleset at all, T holds; the effect is loss of NAT, isolation and DNS
  forcing (I7 gap below), never an uplink path. I1 does not rely on the
  provider dropping un-NATed packets (unverified, V-08).
- B: no namespace exists before `scupper boot`. Boot order: netns →
  forwarding 0 → hardening sysctls → ruleset → verify → links → routes →
  forwarding 1 unless latched or Disconnected. A crash leaves a prefix;
  every prefix is closed.
- D: the data path is kernel objects only. With scupperd dead, failover stops;
  if the active exit dies, packets wait inside its WireGuard interface (no
  handshake, nothing sent). With edge dead, DNS fails (closed).
- P: a link created but not yet moved is down in the host and has no peer; a
  moved but unconfigured exit has no peer and sends nothing. A failed
  config apply re-plans toward the previous version (§8).

**I2 Kernel-enforced**
- S: the path and its absence are links, routes and nft rules. No userspace
  process forwards client packets; the DNS forwarder only answers queries.
- F/A: route replace and `nft -f` are kernel-atomic; no process holds a gate.
- B: before `scupper boot` there is no namespace, hence no path. Forwarding
  in the namespace is 1 only after the ruleset is verified.
- D: watchdogs restart processes; no unit has a stop action that tears
  protection down, and no cleanup handler loosens anything.
- P: each repair is a `Restore` or `Tighten` variant; a partial repair is a
  prefix of a safe plan (property-tested).

**I3 Truthful health**
- S: `check` returns 0 only after observing, in order: topology T, exact
  ruleset, admin intent, fresh active handshake, forwarding, the kernel's
  route answer for every client address (`route get … iif wg0`), an exit
  probe through the real route, a DNS answer, daemon liveness.
- F: during failover `check` returns 4 for a bounded grace window, then 3 if
  the switch is stuck (§12).
- A: `check` compares against the ruleset of the *applied* version; a pending
  version is reported as such.
- B: before boot completes, stage 1 fails (`NetnsMissing` → 2) or stage 4
  fails (forwarding 0 → 3); never 0.
- D: `check` runs its probes itself and does not need scupperd; run locally
  (or over SSH) a dead daemon gives 5, never 0. Via the tunnel API a dead
  scupperd gives `503 supervisor_unavailable` and the CLI falls back to SSH,
  which runs the local check. Edge never serves a cached verdict older than
  30 s as current (§13). The heartbeat stops when scupperd stops.
- P: an observation that fails is exit code 1, never a "safe" code. A known
  violation wins over an observation error.
- Shared state: in the netns layout the client path shares with other
  daemons the host's routing of encrypted UDP, the host input filter (ufw, a
  cloud firewall) and the UDP listen port of `wg0`. Exit-side transport is
  watched through exit handshake age; the client side through stage 4
  (`wg0` public key and listen port as configured, a host UDP socket bound
  to that port) and client handshake ages (warning only, §12). These affect
  availability only, never containment. In the M1 (v1) layout, policy rule
  1000 and table 51820 are shared with networkd (owned via the networkd
  drop-in, watched by the route probe), and **the host ruleset is shared
  with `nftables.service`**, whose stock unit flushes the ruleset on stop.
  In that layout the forward `policy drop` is the only barrier between `wg0`
  and the uplink while the exit tunnel is down, rule 1000 is missing or the
  gateway is disconnected. M1 is therefore never deployed to a production
  gateway: it runs only in a lab namespace or VM (decision D-1 in §19).

**I4 Repairs only tighten or restore**
- All automatic actions are variants of `enum Repair`, each statically
  classified `Restore` (bring kernel state back to the rendered config) or
  `Tighten` (forwarding 0, link down, delete foreign rule/tc, flush
  conntrack, route unreachable). No variant adds an accept, routes to a
  non-exit, or enables forwarding without a same-tick verified ruleset.
- F: the failover machine's output alphabet is {route to configured exit,
  unreachable, conntrack flush, exits down, events}. A logic bug can choose a
  bad VPN exit or close the path, never open one.
- When a repair budget is exhausted, the gateway ends closed (forwarding 0)
  for safety drift and alerts. That state is a **persisted quarantine
  latch** (ADR 0031): while it is set no repair, boot step or planner step
  may raise forwarding; only `scupper repair clear` or a verified full
  `scupper apply` clears it (property-tested).

**I5 Privacy**
- The forwarder has no code path that writes query names. Event and metric
  types have no destination, domain or payload fields (serialization test
  over every variant). nft counters are per chain or interface. Conntrack is
  never dumped to logs. Heartbeat and alert payloads are typed operational
  fields only.

**I6 Secrets stay local**
- Config holds `*_ref` names; keys are files `/etc/scupper/secrets/<kind>/<ref>`,
  root 0600, opened without following symlinks (§8). `wg set … private-key
  /dev/stdin` passes keys via stdin (`/dev/stdin`), never argv or env. The exec layer has an
  explicit allow-list of `wg` invocations (`show <if>` with
  `latest-handshakes`, `endpoints`, `allowed-ips`, `transfer`, `peers`,
  `listen-port`, `public-key`, `persistent-keepalive`; `set` with key files
  by path) and refuses everything else, including `showconf`, `show … dump`,
  `show … private-key` and `show … preshared-keys`. Key bytes in memory are
  `Zeroizing` and have no `Debug` or `Serialize`. Client keys are generated
  on the client. Config bundles cannot contain secrets (schema has no
  key-typed field; export refuses `secrets/`).

**I7 Isolation**
- S: `input` policy drop admits only DNS, API and rate-limited ping from
  client tunnels; no client→client accept; exits only get established
  replies.
- F: ruleset unchanged by failover.
- A: atomic.
- B: forwarding stays 0 until the ruleset is verified.
- D: kernel state; unaffected.
- **Known gap:** if someone with root flushes the namespace ruleset at
  runtime, isolation is lost until the next tick (≤ 2 s plus exec time)
  sets forwarding 0. There is never an uplink leak in that window (T).

---

## 3. Topology and state ownership

### Namespace layout (M2 onward)

```
 host (init) netns                                netns "scupper"
┌───────────────────────────────────┐            ┌───────────────────────────────────────┐
│ eth0  198.51.100.7 (uplink)       │            │ lo                                    │
│ sshd  (break-glass, public addr)  │            │ wg0     10.99.0.1/24  fd00:99::1/64   │◀── Mac
│ UDP sockets of wg0 and ex-*       │◀═encrypted═│ ex-ch1  10.2.0.2/32 2001:db8:2::2/128 │──▶ exit A
│   (WireGuard birthplace)          │            │ ex-nl1  10.2.0.2/32 (v4 only)         │──▶ exit B
│ scupperd (root): reconcile,       │            │ scupper-edge (unprivileged):          │
│   health, failover, alerts and    │◀─unix sock─│   DNS forwarder :53, API :7380,       │
│   heartbeat via eth0, event log   │            │   /metrics                            │
│ probe children (enter the netns)  │            │                                       │
└───────────────────────────────────┘            └───────────────────────────────────────┘
```

Routing in the namespace (ADR 0016): **no policy routing**. The main table
holds, per family, exactly one default route: `dev <active exit>` or
`unreachable`. Kernel connected and local routes are the only others. The
RPDB stays at kernel defaults (0, 32766, 32767).

### Ownership

Principle (ADR 0017): **scupper owns the namespace completely and owns nothing
in the host namespace except its own files and units.** Inside the namespace
there is no other legitimate writer, so drift is always an incident. Outside,
scupper only reads.

| State | Owner | Drift handling |
|---|---|---|
| netns `scupper` (`/run/netns/scupper`), identified by **inode**, fd held by scupperd | `scupper boot` | name gone, inode alive: re-mount from the held fd; inode gone: stop edge, rebuild (§7) |
| WireGuard links `wg0`, `ex-*` | scupper (create in host → move → configure → up) | missing: recreate; foreign link in netns: set down, never delete |
| Addresses on those links | scupper | restore |
| Peers: public key, AllowedIPs, keepalive | scupper | restore. Endpoints are learned by WireGuard (client roaming, provider NAT) and never compared as drift; an exit's endpoint is set from config at creation and when its handshake is stale |
| Netns routes (v4, v6 main table) | only the failover machine | the table must be exactly the default route plus kernel connected/local routes: restore the default; delete anything else (tighten) |
| Netns policy rules | nobody (kernel defaults) | extra rule: delete (tighten) |
| Netns nftables ruleset (whole ruleset) | scupper: `flush ruleset` + table, one transaction | exact compare every tick; close, reload |
| Netns sysctls (forwarding, hardening) | scupper | restore; re-apply hardening after every forwarding toggle |
| Netns conntrack | kernel; scupper flushes on failover and ruleset restore | none |
| tc qdiscs/filters on netns links | nobody | permitted baseline: the kernel default root qdisc (`noqueue` on WireGuard links) and no filters; any `ingress`/`clsact` qdisc, other root qdisc or filter is a violation: delete (tighten), at once |
| WireGuard UDP sockets (host); the host input filter in front of them | kernel, created by scupper; filter: operator | exits: handshake age; `wg0`: listen port bound in the host, public key as configured, client handshake ages (warnings) |
| Host routes, rules, nft, sysctls, resolver, networkd, sshd | operator / distribution | **not touched, not needed** (one exception: optional `/etc/sysctl.d/90-scupper.conf` with host `ip_forward=0`, written by `install` on a dedicated host; `check` warns on drift, never repairs) |
| `/etc/scupper/`, `/var/lib/scupper/` | scupper | key file mode checked at load |
| Units `scupper-net`, `scupperd`, `scupper-edge` | `scupper install` | `install --check` |

**Host nftables:** scupper never runs `flush ruleset` in the host namespace
and installs no host table in the netns layout. The single exception is M1,
which keeps v1's behaviour of owning `/etc/nftables.conf` (§5.1) and
therefore shares the host ruleset with `nftables.service` (below).

### M1 (v1 layout) ownership

As v1, plus: the networkd drop-in `/etc/systemd/networkd.conf.d/10-scupper.conf`
sets `ManageForeignRoutingPolicyRules=no` and, as a precaution,
`ManageForeignRoutes=no` (whether networkd touches routes in table 51820 on
the unmanaged `proton0` is untested, V-24; a new drop-in takes effect at the
next networkd restart). Rule 1000 and table 51820 are watched only by
`check`'s route probe; no repair code is written for the v1 layout.

**Shared with `nftables.service`.** On Debian and Ubuntu the stock unit runs
`nft flush ruleset` on stop (V-23), and a failed start (for example a broken
`/etc/nftables.conf`) leaves no ruleset. `wg-quick@wg0` does not depend on
that unit, and host `ip_forward=1` comes from sysctl. In the v1 layout this
is a fail-open path whenever the exit tunnel is down, rule 1000 is missing
or the gateway is disconnected: client packets follow the main table to the
uplink, un-NATed. `apply` therefore validates with `nft -c -f` before the
rename (§5.1), and `check` compares the whole host ruleset. The further M1
Because of this, M1 is a lab milestone only (§19, D-1): it is built and
tested in an `unshare -rn` lab and a VM and never deployed to a gateway that
carries real traffic. The first deployment is M2, on a freshly built host
with the namespace layout, which does not depend on `nftables.service`.

---

## 4. Process model, workspace, dependencies

### Processes (ADR 0004)

| Process | Where | Privilege | Role | In data path |
|---|---|---|---|---|
| `scupper-net.service` (oneshot, `scupper boot`) | host → builds netns | root | namespace, sysctls, ruleset, links, routes at boot | no (exits) |
| `scupperd` | host netns | root, no network listener | synchronous reconcile loop, health, failover, repairs, event log, alerts and heartbeat via eth0, control socket; heartbeat fresh checks use a concurrent worker that may commit client session confirmations (§13, ADR 0004 exception) | no |
| `scupper probe …` children | started by scupperd, enter the netns | root until sockets exist, then `scupper-probe` | path, exit-IP and DNS probes | no |
| `scupper deliver …` children | started by scupperd in host netns | `scupper-alert` from exec (`Command::uid`) | one alert/heartbeat HTTPS request | no |
| `scupper-edge` | **whole process in the netns** (`NetworkNamespacePath=`) | user `scupper-edge`, `CAP_NET_BIND_SERVICE` only | DNS forwarder, tunnel API, `/metrics` | DNS only |
| `scupper` | anywhere | caller | CLI | no |
| `scupper mac helper` (LaunchDaemon `net.scupper.helper`, M5a) | Mac | root; root-owned helper and pinned child (ADR 0030, 0033) | pf, supervised `wireguard-go -f`, UAPI, addresses/routes/DNS/MTU, persisted join intent; owner-uid socket authorization (§14); no gateway HTTP parsing | Mac side |
| `scupper mac agent` (LaunchAgent `net.scupper.agent`, M5b) | Mac | logged-in user | network fingerprint, join requests, gateway events, notifications, bundle copies, API token | no |

Rules:
- **No TLS or HTTP parsing as root, except the M6a Mac release downloader
  specified in §14.** Probe children create their sockets
  (setns into the netns via the held namespace fd, `SO_BINDTODEVICE` where
  needed) while single-threaded, then drop supplementary groups, gid and
  uid, verify with `getresuid`/`getresgid` and abort if any id is 0. Delivery
  children are started unprivileged. The M5a Mac helper parses no HTTP. M6a
  permits only its fixed-origin release download into root-owned staging, not
  gateway HTTP/API parsing or caller-controlled download locations (§14).
- **Edge sees a minimal filesystem.** Its unit replaces `/run` with an empty
  tmpfs and binds in only its own socket (§15), so the host resolver's
  Varlink and D-Bus endpoints (`/run/systemd/resolve/`, `/run/dbus/`) and any
  other host-side proxy socket are unreachable from the namespace process.
  Abstract Unix sockets are per network namespace and already separate. A
  negative test (L45) attempts host-mediated resolution from the installed
  edge sandbox. Edge and probe children never dump core (`LimitCORE=0`), so
  no DNS name reaches a core file (I5).
- **No `setns` in multi-threaded processes.** Edge is placed in the namespace
  by systemd before it starts; probe children `setns` before creating any
  thread.
- scupperd is **synchronous**: one reconciler thread owns all state and reads
  a channel of events (ticks, control requests, child completions). Worker
  threads only wait on children. Deterministic and fake-clock testable.
- Edge starts with a current-thread tokio runtime and `hyper`; a synchronous
  implementation is an allowed later simplification (no design change).
- Edge talks to scupperd over its own filesystem Unix socket
  `/run/scupper/edge.sock` (0660 `root:scupper-edge`; path sockets cross
  network namespaces, abstract sockets would not), which accepts only the
  edge operation set (§10). Local administrators use
  `/run/scupper/control.sock`.

### Cargo workspace

```
Cargo.toml          workspace; forbid(unsafe_code) except scupper-darwin (ADR 0034); deny clippy::unwrap_used, expect_used
rust-toolchain.toml pinned
deny.toml
crates/
  scupper-core/     pure, no I/O, no clock, no tokio: config model + validation, renderers
                    (nft, pf, units), verdict + staging, failover machine, planner, parsers
  scupper-proto/    serde types for API, control socket and --json (schema = 1)
  scupper-sys/      Linux adapters: Exec with timeouts and allow-list, System impl, netns, probes
  scupper-darwin/   typed, owned Darwin FFI; private unsafe sys module (ADR 0034)
  scupper-mac/      pf, supervised wireguard-go/UAPI, launchd, network fingerprint (§14)
  scupperd/         bin: reconciler, events, alert/heartbeat scheduling, control socket
  scupper-edge/     bin: DNS forwarder, HTTP API, metrics
  scupper/          bin: CLI (clap), transports, human rendering; hidden boot/probe/deliver
xtask/              leak-test harness, golden update, reproducible release build
tests/golden/       v1 ruleset.golden + egress guard (ADR 0032), netns rulesets, pf anchors, units, --json
```

M1 is a single crate (`scupper`) at the repository root with `rules`,
`parse`, `verdict`, `system`, `cli` modules; the workspace split happens at
the start of M2.

### Dependencies

| Crate | Where | Why |
|---|---|---|
| `thiserror` | all | typed errors |
| `serde`, `toml`, `serde_json` | core, proto, CLI | config and JSON; `deny_unknown_fields` everywhere |
| `ipnet` | core | prefixes |
| `clap` (derive), `clap_complete`, `clap_mangen` | CLI | command tree, completions, man pages |
| `dialoguer`, `comfy-table`, `anstream` | CLI | prompts and pickers, TTY tables, TTY-aware colour (§11) |
| `libc` | darwin | private read-only Darwin FFI (ADR 0034) |
| `rustix` | sys, CLI deploy, darwin, mac qualification | `setns`, credential drop, sockopts; nonblocking deploy stdin and process-group termination on Linux/macOS; Darwin errno and qualification ownership/monotonic clock |
| `socket2` | sys, edge | `bind_device`, `IP_FREEBIND` |
| `ureq` (rustls) | CLI, delivery child | sync HTTPS for API client, sinks, heartbeat |
| `tokio` (rt, net, time), `hyper`, `hyper-util` | edge only | concurrent DNS and HTTP |
| `hickory-proto` | edge, probe | DNS message parsing only |
| `sha2`, `zeroize` | core, sys | hashes; key bytes wiped |
| `sd-notify` | scupperd, edge | watchdog |
| `tracing`, `tracing-subscriber` | bins | stderr logs to journald |
| `proptest`, `pcap-file` | dev | properties; capture parsing |

Rejected for R1: netlink crates (ADR 0003), `axum`, SMTP clients, SQLite,
certificate tooling. Kernel interface is exec of `ip -j`, `nft -j`, `wg`,
`tc -j`, `conntrack`, `sysctl` with absolute paths and a hard timeout per
exec (3 s; probes 8 s). Parsers are tested against outputs captured on
Ubuntu 22.04, Ubuntu 24.04 and Debian 12.

---

## 5. Rulesets, routes, sysctls

### 5.1 M1: v1 parity ruleset

The v1 host-layout commands were retired in M2; the pure v1 renderer and golden remain as regression tests.

`fn ruleset(cfg: &V1Config) -> Result<String, ConfigError>` renders
`tests/golden/ruleset.golden` byte for byte: v1's ruleset plus the post-NAT
egress chain (ADR 0032), reproduced here:

```nft
#!/usr/sbin/nft -f
# Generated by scupper, do not edit. Regenerate with: scupper apply
# The kill switch is the absence of any eth0 exit path below.
flush ruleset

table inet scupper {
	chain forward {
		type filter hook forward priority 0; policy drop;
		iifname "wg0" oifname "proton0" accept
		iifname "proton0" oifname "wg0" ct state established,related accept
	}

	chain postrouting {
		type nat hook postrouting priority 100;
		oifname "proton0" masquerade
	}

	chain output {
		type filter hook output priority 0; policy accept;
		oifname "eth0" ip saddr 10.2.0.2 drop
	}

	chain egress {
		type filter hook postrouting priority 110; policy accept;
		oifname "eth0" ip saddr 10.2.0.2 drop
	}
}
```

Gateway-generated ICMP errors about NATed client flows can take the main-table
route to the uplink; conntrack applies the related flow's NAT after the output
hook, so the output rule cannot see their final exit source address. The egress
chain runs at postrouting priority 110, after source NAT at 100, and drops those
packets on the uplink. The output rule remains for locally generated packets
that do not pass through NAT.

`apply` behaves as v1 with one addition: write a temp file, validate it
with `nft -c -f`, rename it over `/etc/nftables.conf`, `nft -f` it. A file
that does not validate is never renamed into place, so it cannot become the
boot ruleset. This golden and the v1 renderer stay in
the tree until the last v1-layout gateway is retired, then both are deleted
together.

**Exact ruleset comparison (ADR 0013), from M1.** v1 checked that six
substrings occur in `nft list ruleset`; an extra rule such as
`iifname "wg0" oifname "eth0" accept`, or an unconstrained
`ct state established,related accept`, still "matched". M1 replaces it with
kernel canonicalization:

1. Run `unshare --net -- scupper canon <rendered file>` (util-linux
   `unshare`: an anonymous namespace that disappears with the process, so a
   crash leaves nothing behind). The hidden `canon` subcommand first compares
   `/proc/self/ns/net` with `/proc/1/ns/net` and **aborts if they are
   equal**, so a failed namespace switch can never load the file into the
   host. It then runs `nft -f <file>` and `nft -j list ruleset` and prints
   the JSON. A unit test fixes the argv shape.
2. Live: `nft -j list ruleset` in the host (M1: scupper owns the whole host
   ruleset through `flush ruleset`, so any foreign table, netdev chain or
   `dup`/`fwd` statement is a difference) or inside netns `scupper` (M2+).
3. Strip from both: `handle` fields, counter `packets`/`bytes`, the
   `metainfo` object. Keep everything else, including rule order. (R2: the
   elements of sets the renderer marks dynamic are stripped too; their
   declaration, type and flags are kept, §16.)
4. Equal JSON values → `Exact`; table absent → `Missing`; else
   `Differs{live_sha256, want_sha256}`. The canonical form is cached in
   `/run/scupper/` keyed by (rendered sha256, `nft --version`, the nft
   binary's inode and mtime, `uname -r`). Before `Differs` is reported the
   comparison is repeated once with a fresh canonicalization, so a stale
   cache can never produce a violation.

This needs no hand-written normalizer and survives nft's text normalization
(`priority 0` printed as `priority filter`) across versions. Renderer
constraint (E7, test R-07): interfaces are matched by **name**
(`iifname`/`oifname`, `ifname` sets) everywhere except `lo`, so the rendered
text loads in a namespace where our links do not exist.

### 5.2 R1 netns ruleset (complete example)

Example config: one client `mac` (10.99.0.2, fd00:99::2), client tunnel
`wg0`, exits `ex-ch1` (v4+v6) and `ex-nl1` (v4 only), API port 7380. Loaded
with `ip netns exec scupper nft -f`, so `flush ruleset` affects only the
namespace (ADR 0017).

The uplink-side property must hold after NAT: nothing with an exit address or
client address may appear on the uplink, including gateway-generated ICMP errors.

```nft
#!/usr/sbin/nft -f
# Generated by scupper from config version 43 (sha256 3f1c...). Do not edit.
# Loaded inside network namespace "scupper", which contains no uplink: no
# packet can leave it except through a WireGuard tunnel. This ruleset decides
# which tunnel, forces DNS and keeps clients isolated.
flush ruleset

table inet scupper {
	set client_ifaces { type ifname; elements = { "wg0" } }
	set exit_ifaces { type ifname; elements = { "ex-ch1", "ex-nl1" } }
	set exit_ifaces_v6 { type ifname; elements = { "ex-ch1" } }
	set client_nets4 { type ipv4_addr; flags interval; elements = { 10.99.0.2/32 } }
	set client_nets6 { type ipv6_addr; flags interval; elements = { fd00:99::2/128 } }

	# Destinations that are never forwarded for clients (I7 hardening against
	# provider-internal and local networks). Static: no host addresses here.
	set nonglobal4 {
		type ipv4_addr; flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
			     169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
			     224.0.0.0/4, 240.0.0.0/4 }
	}
	set nonglobal6 {
		type ipv6_addr; flags interval
		elements = { ::/127, ::ffff:0:0/96, fc00::/7, fe80::/10, ff00::/8 }
	}

	counter fwd_dropped { }

	# Second layer behind WireGuard's AllowedIPs check.
	chain antispoof {
		type filter hook prerouting priority raw; policy accept;
		iifname @client_ifaces ip saddr != @client_nets4 drop
		iifname @client_ifaces ip6 saddr != @client_nets6 drop
		# Exit peers have AllowedIPs 0.0.0.0/0: a provider-side packet must never
		# carry a client source address.
		iifname @exit_ifaces ip saddr @client_nets4 drop
		iifname @exit_ifaces ip6 saddr @client_nets6 drop
	}

	# Plain DNS is forced: every client query on port 53, to any address,
	# goes to the gateway forwarder on the incoming interface's address.
	chain dns_redirect {
		type nat hook prerouting priority dstnat; policy accept;
		iifname @client_ifaces meta l4proto { tcp, udp } th dport 53 redirect to :53
	}

	# I7: clients reach DNS, the API and ping on the gateway, nothing else.
	# From exits only replies to the gateway's own probes and DNS queries.
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state invalid drop
		ct state established,related accept
		iifname @client_ifaces meta l4proto { tcp, udp } th dport 53 accept
		iifname @client_ifaces tcp dport 7380 accept
		iifname @client_ifaces icmp type echo-request limit rate 10/second accept
		iifname @client_ifaces icmpv6 type echo-request limit rate 10/second accept
		iifname @client_ifaces icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		# TCP of flows whose state was flushed (failover, restore) is invalid
		# (nf_conntrack_tcp_loose=0); reset it so client applications reconnect.
		iifname @client_ifaces meta l4proto tcp ct state invalid reject with tcp reset
		ct state invalid drop
		# Port 53 that reaches forward was not redirected (a flow older than the
		# redirect rule): never forward it.
		iifname @client_ifaces meta l4proto { tcp, udp } th dport 53 drop
		# DoT/DoQ cannot be redirected; reject so clients fall back to 53.
		iifname @client_ifaces tcp dport 853 reject with tcp reset
		iifname @client_ifaces udp dport 853 reject with icmpx type port-unreachable
		iifname @client_ifaces ip daddr @nonglobal4 drop
		iifname @client_ifaces ip6 daddr @nonglobal6 drop
		# Client to exit: any configured exit; the route picks the active one.
		iifname @client_ifaces meta nfproto ipv4 oifname @exit_ifaces accept
		iifname @client_ifaces meta nfproto ipv6 oifname @exit_ifaces_v6 accept
		# Return traffic: directional, established/related only (bug 2).
		iifname @exit_ifaces oifname @client_ifaces ct state established,related accept
		# Deny by omission: no client-to-client, no new flows from exits.
		counter name "fwd_dropped" drop
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname @exit_ifaces masquerade
	}

	# Locally generated packets (kernel RSTs and ICMP errors, forwarder
	# upstream queries, probes) may only use the namespace's own tunnels
	# (bug 3). A foreign interface becomes a drop, not a path.
	chain output {
		type filter hook output priority filter; policy drop;
		oif "lo" accept
		oifname @client_ifaces accept
		oifname @exit_ifaces accept
	}
}
```

Feature gating (the renderer is a pure function of config; each variant has
a golden):

| Part | Present from |
|---|---|
| sets, antispoof, input (without 53/7380), forward (client→exit, return), postrouting, output | M2 |
| `dns_redirect`, input port 53, forward port-53 drop, 853 rejects, `nonglobal4/6` | M4 (with the forwarder; before M4 clients use the provider resolver `10.2.0.1` directly, which `nonglobal4` would block) |
| `exit_ifaces_v6` non-empty | M4, only for exits whose v6 support is verified (V-11) |
| input port 7380 | M5b |

Why each part exists:
- `antispoof`: WireGuard already enforces AllowedIPs; this covers a peer
  configured too broadly on the gateway (R2 router peers, mistakes). Exit
  peers legitimately have AllowedIPs `0.0.0.0/0`, so the exit rules stop a
  provider-side packet with a client source address from reaching edge or a
  client. Binding return traffic to the exit a flow left through (a
  conntrack mark) is deferred to R2 multi-provider.
- forward port-53 drop: NAT is decided on a flow's first packet, so a DNS
  flow to an outside resolver that existed before `dns_redirect` was loaded
  would otherwise keep bypassing the forwarder (apply also flushes conntrack
  when the NAT or forcing rules change).
- invalid-TCP reset: a conntrack flush does not reset connections by itself;
  with `nf_conntrack_tcp_loose=0` the next segment of a flushed flow is
  invalid and the client gets a reset instead of a silent hang.
- `input` policy drop: I7. The API port is unreachable from exits by rule and
  from the uplink by topology.
- `forward`: exactly two accepted shapes. The family split sends v6 only to
  exits declared and verified v6-capable. The `nonglobal` sets contain no host
  addresses, so host address changes cannot affect the client path.
- `postrouting`: masquerade only on exits. Several exits share `10.2.0.2`;
  that is fine for masquerade and source selection.
- `output` policy drop: kernel-generated packets can only use our tunnels.

### 5.3 Routes written by the failover machine

The only non-kernel routes in the namespace:

```
ip -n scupper    route replace default dev ex-ch1      # active exit
ip -n scupper -6 route replace default dev ex-ch1      # active exit is v6-capable
ip -n scupper -6 route replace unreachable default     # active exit has no v6: ICMPv6 error, apps fall back fast
ip -n scupper    route replace unreachable default     # Disconnected or no healthy exit
ip -n scupper -6 route replace unreachable default
```

`unreachable` (not `blackhole`) so applications get an error at once instead
of hanging until timeout.

### 5.4 Namespace sysctls

Set by `scupper boot`, read back every tick, re-applied after every
forwarding change (writing `net.ipv4.ip_forward` rewrites every device's
`forwarding` and `accept_redirects`; it does not touch `rp_filter`, but all
values are re-applied and read back anyway), and set explicitly rather than inherited (a new netns
copies IPv4 `all`/`default` values from the host, e.g. Ubuntu's
`rp_filter=2`):

| Sysctl (in netns) | Value | Why |
|---|---|---|
| `net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding` | 0 until verified, then 1 | gate |
| `net.ipv4.conf.{all,default,<each link>}.rp_filter` | 0 | standby probe replies arrive on a link with no route back while the default is elsewhere or `unreachable`; with rp_filter on, standbys never qualify and the gateway cannot leave FailClosed. Source validation is done by AllowedIPs and `antispoof`. |
| `net.ipv4.conf.{all,default}.accept_redirects`, `send_redirects`, `accept_source_route` | 0 | hardening |
| `net.ipv6.conf.{all,default}.accept_ra`, `accept_redirects`, `autoconf` | 0 | no route/address injection |
| `net.ipv4.conf.all.proxy_arp`, `net.ipv6.conf.all.proxy_ndp`, `net.ipv4.conf.all.route_localnet` | 0 | hardening |
| `net.netfilter.nf_conntrack_tcp_loose` | 0 | after a conntrack flush, mid-stream TCP is invalid and reset (§5.2) instead of being picked up again (V-25) |

Order whenever forwarding changes: write forwarding → re-apply all hardening
values → read back all → mismatch is a repair item.

---

## 6. Exit health and the failover state machine

### Signals per exit

| Signal | Mechanism | Active | Standby | Timeout |
|---|---|---|---|---|
| handshake | `wg show <if> latest-handshakes` | 5 s | 5 s | – |
| path probe | DNS query (A record of the first probe hostname) to the exit's provider DNS, **through that exit** | 10 s; 2 s while Suspect | 30 s | 3 s |
| exit-IP probe | HTTPS GET to configured targets (default `https://ifconfig.me/ip`, `https://icanhazip.com/`); the probe resolves the hostname with its own DNS query through the same exit, then connects to that IP with SNI; success if either target returns a parseable IP | 60 s | 5 min | 8 s |

- Active-exit probes use **unbound** sockets in the namespace: locally
  generated packets take the output route lookup, which in a namespace
  without policy rules agrees with the forwarding lookup for client packets.
  `check` additionally runs `ip route get … from <client> iif wg0`; neither
  replaces the other.
- Standby probes use `SO_BINDTODEVICE` to the standby link (the route points
  at the active exit). They must work while the default route is
  `unreachable` (V-02). They run over **IPv4 only**: IPv6 output routing
  applies strict interface matching to bound sockets and has no on-link
  fallback, so a bound v6 probe has no route while the v6 default is
  elsewhere or `unreachable` (V-22). An exit's v6 capability is verified
  while it is active (stage 5 v6, stage 6 over v6) and by V-11; standby
  qualification says nothing about v6.
- Nothing in the namespace uses the host resolver (`/etc/resolv.conf` points
  at `127.0.0.53`, which does not exist there). Edge never resolves names.
- An exit-IP equal to any host uplink address is a **violation** (2), not a
  failover.
- Latency is measured and exported, never used for switching in R1.

**Exit quality (informational in R1).** From the probes already running,
scupperd keeps per hot exit a bounded window of probe round-trip times and
outcomes (in memory, last 1 h): median and p95 RTT, and the probe failure
rate. Cold exits keep their last measurement with its age. `exit list`
shows these, `exit show` adds the history, and they are exported as metrics
(§13). Failover order is unchanged by them; R2 latency-based policies may
use them. `exit test EXIT --speed` runs an on-demand throughput test: one
HTTPS download from `health.speed_test_url` (config), bounded to 25 MB and
10 s, from a probe child bound to that exit only, never via the uplink. A
cold exit is brought up only for the test and only if that keeps at most
two exits hot; otherwise the test is refused with a message naming the
limit. Probe and speed-test targets are config, not user traffic, so I5 is
unaffected. Aggregation (median, p95, failure rate, window eviction) is a
pure function with unit tests; the hot-session check is a pure function
with a test that the speed test is refused when it would exceed two hot
sessions. Proton's server-load figure (undocumented API) is R2, optional
and isolated: if it breaks, nothing else is affected.
- Hard Down: handshake stale > 180 s (keepalive 25 s gives a re-handshake
  about every 2 min), link or peer missing, key file missing.

**Common-mode rule.** A probe failure counts against an exit only if at
least one other exit's path probe succeeded within the **comparison window**
(the last 20 s on the monotonic clock), or the exit's own handshake is
stale. When the active exit turns Suspect, scupperd immediately runs a bound
path probe on the hot standby, so a fresh comparison exists within about 3 s
instead of waiting for the 30 s standby cadence. If every probed exit fails
at once, the probe target or the gateway is suspect: no switch, verdict 3
`CommonModeProbeFailure`, alert. With a single configured exit, probe
failures alone never cause a switch.
A comparison witness must be non-Down with a successful latest probe within the window (a same-round failure invalidates it), and switches including automatic failback are blocked when all recent observed probes fail, regardless of Down or unprobed standbys.

**No comparison available** (cold standbys only, or the hot standby is
itself Down): if the active exit has failed its probes for 60 s with a fresh
handshake, scupperd brings up the next cold candidate as a **qualifier** (it
takes the standby's hot slot, so at most two exits are up) and qualifies it
(handshake + 3 path successes). If it qualifies, the active exit's failures
count and normal failover applies; if it fails too, the failure is
common-mode. This covers "handshake works, payload forwarding fails" with
cold standbys (L48).

### Per-exit health

```
Unknown ──fresh handshake + 3 consecutive path successes──▶ Healthy
Healthy ──1 counted failure──▶ Suspect ──1 success──▶ Healthy
Suspect ──3 consecutive counted failures──▶ Down
Unknown ──initial window: no new handshake, or link/peer absent before readiness──▶ Unknown
any ──hard fault outside that exemption (stale handshake, link/peer/key missing)──▶ Down
Down ──fresh handshake──▶ Recovering ──3 consecutive successes spanning ≥ 30 s──▶ Healthy
Recovering ──any failure──▶ Down
```

The initial window is `policy.initial_qualification_seconds` (default 60 s,
30..=300 s), measured from cold start or Disconnected → Auto/Prefer/Pin. A
never-handshaken Unknown exit stays Unknown through the window. A retained
handshake at or before the window start has the same exemption: its current
age is at least the time elapsed since the window opened. This holds whether
the kernel retains or clears the handshake across link down/up. A handshake
fresh inside the window that then becomes stale is hard Down and pages immediately.
Link/peer absence before the first ready link/peer observation is also exempt,
regardless of its cause, including inherited link state on cold start. That
ready observation ends the link exemption, so later loss is hard Down and pages
immediately, as does a missing key. At the first tick strictly after the window,
missing or pre-window stale handshakes and pending link/peer absence become Down
and page once. A link that never comes up therefore pages by window + one tick
(2 s at normal cadence). Unknown never authorizes a route.
Activation or verified resume ends qualification, so a subsequent hard outage
pages immediately even inside the original window.

Detection of a dead active exit through probes: ≤ 10 s to the first failure,
then two more at 2 s: about 15 s.

### Intent and global state (ADR 0010)

```
Selection (persisted, survives reboot): Auto | Prefer(exit) | Pin(exit) | Disconnected
Global:                                 Active(exit) | FailClosed(reason)
```

Candidate order: `Auto` = configured `policy.exits`; `Prefer(x)` = x first,
then the configured order; `Pin(x)` = only x; `Disconnected` = none.
`exit use X` sets `Prefer(X)`; `exit use X --pin` sets `Pin(X)`;
`exit auto` sets `Auto`.

| From | Condition | To | Actions |
|---|---|---|---|
| Active(e) | e Down, first Healthy candidate c ≠ e | Active(c) | SetRoute(c), FlushConntrack, NotifyEdge, Emit(Failover) |
| Active(e) | e Down, no Healthy candidate | FailClosed(NoHealthyExit \| PinnedExitDown) | SetRoute(Unreachable), FlushConntrack, Emit(FailClosedStarted) |
| FailClosed(_) | selection ≠ Disconnected, unreported closure; initial window expired or cause is not initial qualification | FailClosed(_) | Emit(FailClosedStarted), once |
| FailClosed(_) | selection ≠ Disconnected, a candidate Healthy | Active(first Healthy) | SetRoute, NotifyEdge, Emit(FailClosedEnded{duration}) only if closure was reported |
| any | selection := Disconnected | FailClosed(AdminDisconnected) | SetRoute(Unreachable), FlushConntrack, SetExitsDown |
| any | selection changed by admin | re-evaluate immediately with the new order | as above |
| Active(e) | **only if `failback = "auto"`**: a candidate p ordered before e Healthy ≥ `failback_hold` (10 min) and ≥ `min_dwell` (120 s) since the last switch, failback not suppressed | Active(p) | SetRoute(p), FlushConntrack, NotifyEdge, Emit(Failback) |
| Active(e) | > 4 switches in 30 min | unchanged; failback suppressed 1 h | Emit(Flapping) |

**Sticky by default** (`failback = "manual"`): after a failover the gateway
stays on the working exit. Every switch resets all flows and changes the
public IP; switching back gains no safety.

**Switch procedure** (ADR 0016): `route replace` v4, `route replace` v6 (exit
or `unreachable`), `conntrack -F` inside the namespace (flows NATed via the
old exit cannot survive a public-IP change; the flush invalidates state, it
does not itself reset connections: with `nf_conntrack_tcp_loose=0` the next
client TCP segment of such a flow is invalid and answered with a reset
(§5.2), other packets are dropped, and safety is judged by packet admission
and routing, not by the flush), notify edge of the new DNS upstream
(edge flushes its cache), emit the event. Every intermediate state routes to
a configured exit or `unreachable`. After a crash scupperd re-observes and
never trusts its memory of a phase.

**Standby mode** (ADR 0011): `standby = "hot"` (default) keeps the active
exit and the next candidate up so the standby's health is known and a switch
is one route change (~15 s outage). It needs one provider session per hot
exit; any number of exits may be configured, at most **two** are hot (§8),
and hot standby is relied on only after V-09 confirms the provider account
permits two simultaneous WireGuard sessions sharing `10.2.0.2`.
`standby = "cold"` keeps only the active exit up; on Down it brings the next
candidate up, qualifies it (handshake + 3 path successes at 2 s) and then
switches: roughly 30-60 s outage, no extra session.

### Types

```rust
pub struct ExitId(String);                        // validated config id
pub struct ExitIfname(String);                    // constructible only from a configured exit
pub enum RouteTarget { Exit(ExitId), Unreachable }

pub enum ExitHealth {
    Unknown,
    Healthy { since: MonoTime },
    Suspect { failures: u8, since: MonoTime },
    Down { since: MonoTime, reason: DownReason },
    Recovering { successes: u8, since: MonoTime },
}
pub enum Selection { Auto, Prefer(ExitId), Pin(ExitId), Disconnected }
pub enum FailClosedReason { AdminDisconnected, NoHealthyExit, PinnedExitDown(ExitId) }

pub struct Failover {
    selection: Selection,
    active: RouteTarget,
    health: BTreeMap<ExitId, ExitHealth>,
    switches: VecDeque<MonoTime>,
    failback_suppressed_until: Option<MonoTime>,
}

pub enum FailoverInput { Handshakes(..), ProbeResult(..), SelectionChanged(Selection), Tick }
pub enum FailoverAction { SetRoute(RouteTarget), FlushConntrack, SetExitsDown, NotifyEdge(ExitId), Emit(Event) }

impl Failover {
    /// Pure; all time comes in as `now`.
    pub fn step(&self, now: MonoTime, input: FailoverInput, cfg: &FailoverConfig)
        -> (Failover, Vec<FailoverAction>);
}
```

All intervals (holds, dwell, flap suppression, grace, budgets) use
`MonoTime` (`CLOCK_BOOTTIME`), so clock steps cannot expire or stall them;
wall-clock time is used only for display and event timestamps. Holds do not
survive a reboot; they restart from zero, which can only delay a failback.

---

## 7. Watch and repair loop

Level-triggered polling (ADR 0022): every tick observes the full state and
compares it with the desired state derived from (applied config version,
persisted selection, failover state). scupperd never trusts its memory of
what it did; a crash between action and bookkeeping is harmless.
`ip monitor`/`nft monitor` may later be added as a wake-up hint without
changing the logic.

### Cadence

| Every | Observation |
|---|---|
| 2 s | netns inode; links, addresses, peers; routes v4/v6; rules; ruleset fingerprint; sysctls; tc on our links |
| 5 s | `wg show all latest-handshakes` (in netns) |
| 10 s (2 s Suspect) | active path probe |
| 30 s | standby path probes; DNS self-test against the forwarder; edge liveness |
| 60 s | active exit-IP probe; heartbeat (§13) |
| 5 min | standby exit-IP probes |

The systemd watchdog (`WatchdogSec=30`) is fed **only at the end of a
complete iteration**, so a hung exec or a stuck loop counts as a hang.

**Tick budget.** The safety observations (netns inode, links, ruleset
fingerprint, forwarding, tc) run first in every tick, each exec bounded at
3 s and the group at 6 s. Probes run in children and never block the tick.
Event `fsync` runs on a writer thread, so a stalled disk delays the record,
never a safety action. The reaction bound for safety drift is therefore one
tick interval plus the safety group: about 2 s normally, at most 8 s with
stalled tools. L7 and L21 measure it, and the measured numbers are the ones
this document quotes.

**DNS self-test** (M4+): a query for `<random label>.example.com` with a
fresh label every run, so the cache cannot answer; any upstream response,
NXDOMAIN included, is success. It is sent from the namespace to
`10.99.0.1:53` over UDP and TCP (and `[fd00:99::1]:53` when a client has
v6), so it tests the client-facing listeners, and it compares edge's
upstream generation with scupperd's.

### Repairs

Disconnected keeps all forwarding gates at 0.

| Drift | Detected by | Repair (in order) | Class |
|---|---|---|---|
| Ruleset missing or differs | fingerprint | forwarding 0 (both families, **immediately**, no debounce) → `nft -f` rendered file → verify → `conntrack -F` (drops flows created during the gap) → forwarding 1 unless latched or Disconnected → re-apply hardening → read back | Tighten, then Restore |
| Forwarding 0 with verified ruleset, no quarantine latch, not Disconnected | sysctl | forwarding 1 (only with an exact match on the same tick, unless latched or Disconnected), re-apply hardening | Restore |
| Hardening sysctl differs | sysctl | write, read back | Restore |
| Route missing or wrong | route table | `route replace` with the failover machine's current target | Restore |
| Extra route in the netns main table | route table | delete | Tighten |
| Client or exit link missing | link list | recreate: host (down) → move → configure → up | Restore |
| Address or peer config differs | `ip -j addr`, `wg show … peers/allowed-ips/persistent-keepalive` (learned endpoints are not compared) | reapply from config | Restore |
| Foreign link in netns | link list | at once (no debounce): `ip link set down`, alert, never delete | Tighten |
| Extra policy rule in netns | `ip -j rule` | delete | Tighten |
| tc qdisc/filter beyond the baseline (§3) on any netns link | `tc -j` | at once (no debounce): set the link down if it is foreign, delete the hook, alert | Tighten |
| Netns name gone, inode alive (held fd or edge's `/proc/<pid>/ns/net`) | stat of `/run/netns/scupper` | re-create the mount point and bind-mount the existing namespace to it | Restore |
| Netns inode gone | no holder | stop edge, rerun the boot procedure, then start edge | Restore |
| Edge in another namespace (`/proc/<edge pid>/ns/net` inode ≠ held inode) | `stat` | restart edge | Restore |
| Leftover host-side link of ours (crash between `ip link add` and the move) | host link list: our name, kind `wireguard`, down, no peers | delete it, continue the boot procedure; any other host link with that name stops boot (closed) | Restore |
| Exit handshake stale | handshakes | failover (§6); re-set the peer endpoint from config to force a handshake | Restore |
| Edge dead | systemd, DNS self-test | none beyond alerting (systemd restarts it) | – |
| Host-side state | not observed for repair | none (T); optional host `ip_forward` warning | – |

Rebuilding while the old namespace is alive would create a second namespace
whose new `wg0` cannot bind its listen port; this is why the inode, not the
name, identifies the namespace. `BindsTo=` links edge only to the *unit*: a
oneshot with `RemainAfterExit=yes` stays active when the namespace object is
deleted or replaced, and `NetworkNamespacePath=` is resolved only when edge
starts. The namespace identity is therefore checked by scupperd every tick
(row above), scupperd restarts edge after any rebuild, and scupperd's unit
keeps edge running with `Upholds=` (V-28).

**Not repairable by design:** anything needing a state looser than config;
key file missing or wrong mode (that exit stays Down, alert); invalid config
version (stay on the applied version, alert).

### Budgets and fighting

- At most **3 Restore repairs per object per 10 min** (monotonic clock);
  for safety drift (ruleset, foreign link, tc) the budget is per drift
  class, so changing names or handles does not reset it. Tighten repairs
  are never budgeted. When exhausted: stop restoring that object, emit
  `RepairSuppressed`, and for safety drift **set forwarding 0 and the
  quarantine latch** (ADR 0031): the latch is held in memory before the
  first step, forwarding goes to 0, the drift is tightened away, then
  `state.json` records `quarantine {reason, object, since}` (fsynced); boot step 6 and every
  planner and repair step refuse to raise forwarding while it is set; only
  `scupper repair clear` or a verified full `scupper apply` removes an ordinary
  durable safety-budget latch, with an `AdminAction` event. Failed latch
  persistence sets the typed `uncertain` flag in memory; `scupper connect` may
  also clear this uncertainty, including a safety latch whose persistence failed.
  Reason text never selects which latches connect may clear.
  Before a safety-budget Restore, `repair-state.json` durably reserves the attempt
  with its Unix timestamp. Other restores checkpoint best effort. The armed flag
  covers only one restore's execution and verification and is cleared when it ends, even on failure;
  armed status and successful attempt counts never synthesize a quarantine in
  startup or `check`. The latch itself is checkpointed before replacing
  `state.json`. Only failed latch persistence writes the best-effort
  `/run/scupper/latch-uncertain` marker. An unreadable/corrupt checkpoint, a recorded
  quarantine, or the marker keeps the gateway latched; a missing checkpoint is no
  record. Under the writer lock at daemon start or boot, readable legacy state
  with an applied version and no marker receives an empty checkpoint and one
  best-effort `RepairCheckpointCreated` audit event. An audit failure logs and
  raises a persistence alert without aborting initialization. Daemon rebuild,
  apply and rollback reuse the existing audit handle. Existing state quarantine
  is preserved. New uncertainty metadata lives only in `repair-state.json`;
  `state.json` keeps the strict previous-release schema for deploy rollback.
  Rollback caveat: a latch that exists when a deploy rolls back to the
  previous release and is cleared there is not recorded in
  `repair-state.json`, so the next upgrade reports it as an uncertain latch
  (closed, Critical); one `scupper connect` clears it. Fails closed, never open.
  Attempt timestamps survive restart with only their remaining ten-minute
  window; entries at least 600 seconds old and legacy count-only entries expire.
  Future wall timestamps clamp to startup time. Runtime expiry uses monotonic
  time. Exhausting three successful repairs does not latch until a subsequent
  restore is refused for budget. Suppression of a safety restore ends closed.
- Debounce: drift must be seen on 2 consecutive ticks before a repair, except
  ruleset drift (forwarding 0 at once), foreign links and tc hooks (acted on
  at once).
- Unknown link or tc inventory inside the gateway namespace closes forwarding and
  takes the client link down immediately, in the same tick; it never waits for the
  restore debounce. A failed per-link read triggers one link re-dump within the
  same safety deadline: absence of both the name and ifindex drops the vanished
  record; a present or replacement link, new identity, or failed re-dump retains
  Unknown. Once inventory is known and safe, an otherwise configured, owned client
  link is raised with `LinkUp` before forwarding reopens. LinkUp uses the same
  applied-version, ruleset, conntrack-flush, disconnect and quarantine gates as
  forwarding restoration, preserving its ifindex, addresses and peers.
  Host-side inventory failures retain the existing restore
  debounce and block speculative host link creation without flapping the client.
- **One writer** (ADR 0028): every code path that mutates kernel or
  persistent state (the boot procedure, the scupperd tick, a local `apply`
  while scupperd is down, the deploy rollback executor) holds the exclusive
  lock `/run/scupper/writer.lock` (`flock`) for its whole step sequence. The
  property "every prefix is safe" is proved for one writer; the lock makes
  that the only case.
- In the netns layout the only possible "other writer" is a human with root;
  stopping and alerting is the right response to fighting.
- Disk errors never block a tightening safety repair; automatic Restore requires
  a durable checkpoint; the event is kept in memory and
  `PersistenceFailed` is raised.

### Planner

`plan(desired, observed) -> Vec<Step>` is pure. Steps are ordered tighten
before loosen: remove an exit from the route before deleting its link,
delete links before shrinking ruleset sets, grow ruleset sets before
creating links. Each step is idempotent. Property: **every prefix of every
plan satisfies `safe(state)`** (no forward path to a non-exit; forwarding on
implies a verified ruleset). On a failed step, scupperd re-plans from the
observed state toward the **previous** applied version and alerts;
`applied_version` is the convergence target, published under closed gates before
  target boot; it does not claim successful verification. A failed
live apply restores the previous version and reports its rollback result (§18).

---

## 8. Configuration

### Model

One **site** file (TOML, `schema = 1`) describes gateways, client-facing
identities, exits (per gateway, since keys are local), users, devices,
alert sinks and the heartbeat. Each gateway applies its own section,
selected by the local file `/etc/scupper/gateway-id`. Stable IDs everywhere.
Sections for R2 features are **rejected** by R1 validation ("not supported in
this release"), never ignored. Secrets are `*_ref` names resolved to
`/etc/scupper/secrets/<kind>/<ref>` (root, 0600; directories 0700) (ADR 0023).
A ref matches `[a-z0-9][a-z0-9-]{0,62}` (no separators, no dots). `kind`
follows from the field (`wg` for `private_key_ref`, `url` for `url_ref`), so
a URL field can never name a key file. Files are opened relative to a
directory descriptor with `O_NOFOLLOW`; the opened object must be a regular
file, root-owned, 0600, in a root-owned 0700 directory. Content is validated
per kind (a WireGuard key decodes to 32 bytes, a URL parses as `https`), and
errors name the ref, never the content. Delivery children receive URL values
from scupperd over a pipe, never by reading the file.

```toml
schema = 1

[site]
name = "home"
primary = "gw1"                      # R2: config authority; R1: must equal the only gateway

[identities.edge]                    # client-facing WireGuard identity (R2 HA may share it)
public_key = "<base64 public key>"
private_key_ref = "wg0"              # /etc/scupper/secrets/wg/wg0
listen_port = 51820

[gateways.gw1]
netns = "scupper"
uplinks = ["eth0"]                   # checks only: exit IP must not equal an uplink address
endpoint = "198.51.100.7:51820"      # what clients dial; literal IP

[gateways.gw1.client_tunnel]
ifname = "wg0"
identity = "edge"
address4 = "10.99.0.1/24"
address6 = "fd00:99::1/64"
mtu = 1420

[gateways.gw1.api]                   # M5b
port = 7380

[gateways.gw1.dns]                   # M4
block_dot = true                     # must be true in R1
cache = true                         # in memory only

[[gateways.gw1.exits]]
id = "ch1"                           # stable machine ID: config refs, events, metrics labels
name = "Zurich"                      # display name, editable (`exit rename`)
tags = ["fast"]                      # optional labels; R2 policies may select by tag
provider = "proton"
ifname = "ex-ch1"                    # 1-15 chars, prefix "ex-"
private_key_ref = "exit-ch1"
peer_public_key = "<base64 public key>"
endpoint = "203.0.113.10:51820"      # literal IP, no host resolver at boot
address4 = "10.2.0.2/32"
address6 = "2001:db8:2::2/128"       # present and verified => v6-capable
dns = ["10.2.0.1"]                   # literal IPs
keepalive = "25s"
mtu = 1420
enabled = true

[[gateways.gw1.exits]]
id = "nl1"
name = "Amsterdam"
provider = "proton"
ifname = "ex-nl1"
private_key_ref = "exit-nl1"
peer_public_key = "<base64 public key>"
endpoint = "203.0.113.20:51820"
address4 = "10.2.0.2/32"
dns = ["10.2.0.1"]

[policy]                             # R1: one global ordered list
exits = ["ch1", "nl1"]
failback = "manual"                  # manual (default) | auto
failback_hold = "10m"
min_dwell = "120s"
standby = "hot"                      # hot | cold
initial_qualification_seconds = 60   # 30..=300; cold start and reconnect

[health]
handshake_stale = "180s"
failover_grace = "30s"
probe_targets = ["https://ifconfig.me/ip", "https://icanhazip.com/"]
route_probe_dst4 = "1.1.1.1"
route_probe_dst6 = "2606:4700:4700::1111"
speed_test_url = "https://speed.example.net/25MB.bin"   # exit test --speed only
require_daemon = true                # check exits 5 when scupperd is not alive

[users.admin]
role = "admin"

[devices.mac]
user = "admin"
public_key = "<base64 public key>"
address4 = "10.99.0.2/32"
address6 = "fd00:99::2/128"
api_token_sha256 = "<hex>"           # token generated on the Mac; only its hash is here
gateways = ["gw1"]                   # R2 client-side HA: several entries

[alerts.sinks.phone]
kind = "ntfy"
url_ref = "ntfy-url"                 # topic URL is a credential
min_severity = "warning"

[alerts.sinks.chat]
kind = "webhook"
preset = "telegram"                  # telegram | pushover | generic
url_ref = "telegram-url"
min_severity = "critical"

[heartbeat]
kind = "healthchecks"                # the only R1 kind: alerts when pings stop, understands /<code>
url_ref = "heartbeat-url"
interval = "60s"
report = "status_code"               # ok_only | status_code

# R2, rejected by R1 validation:
# [groups.*], [[policies]], [[allow]], [providers.*] other than proton,
# an identity referenced by more than one gateway, more than one gateway section
```

### Validation (pure)

- ifnames 1–15 chars `[a-z0-9-]`, unique per gateway; exit names start with
  `ex-` and are disjoint from client names and `uplinks`.
- Exit `name`: 1–32 printable characters, unique per gateway
  case-insensitively, and never equal to another exit's `id`. `id` is
  immutable once created; renaming changes only `name`. Tags `[a-z0-9-]`.
- `policy.exits` references existing enabled exits, no duplicates. Any
  number of exits may be configured; R1: at most 2 are **hot** (connected)
  at once: the active exit and one standby. Further exits in the list are
  **cold** candidates, brought up only when failover reaches them (slower
  switch, no provider session used while idle).
- Device addresses are host prefixes (/32, /128) inside the client tunnel
  prefixes, unique; never `0.0.0.0/0` or `::/0`; never overlapping exit
  addresses or DNS.
- Endpoints and DNS servers are **literal IPs**.
- Durations positive; `suspect interval < active probe interval`.
- No key material: the schema has no key-typed field; a lint rejects any
  string that decodes as 32 bytes of base64 except `public_key` fields.
- R1: exactly one gateway; an identity used by at most one gateway;
  `block_dot = true`.
- On the gateway (not pure): referenced secret files exist, root-owned, 0600.

### Versioning (ADR 0012)

```
/var/lib/scupper/config/versions/000043.toml       immutable, 0640 root
/var/lib/scupper/config/versions/000043.meta.json  {parent: 42, sha256, actor, at, reason}
/var/lib/scupper/config/head                       "43" (atomic rename)
/var/lib/scupper/state.json                        {applied_version, selection, quarantine}
/var/lib/scupper/rendered/000043.nft               rendered netns ruleset of that version
/etc/scupper/scupper.toml                          read-only mirror of head (0444)
```

- **The version store is authoritative.** Every change (`config edit/set/load`,
  `exit import`, `device add`, API `POST /v1/config`) creates N+1 with
  `parent = N`. A write whose parent is not head fails (409): compare-and-swap.
- **Risk classes** (ADR 0029): a change that touches `devices`, `users`,
  `identities`, an exit's `endpoint`, `peer_public_key` or any `*_ref`, adds
  an exit, changes alert or heartbeat settings, or adds exits to
  `policy.exits` is **high-risk** and is accepted only over the local socket
  (SSH or root on the gateway). The tunnel API accepts only low-risk changes
  (exit order, enable/disable, names, tags, failback and standby settings,
  health timings). scupperd classifies the diff itself; edge cannot change
  the class.
- `config rollback 41` creates a new version with the content of 41,
  validated under the current schema. History stays linear. Its risk class
  is that of the diff from head, and a rollback that would re-add a removed
  device or a rotated token says so in its confirmation.
- **Durability:** every commit writes the new file, `fsync`s it, renames it
  and `fsync`s the directory, in the order version file, meta, `head`;
  `state.json` likewise. A disconnect is acknowledged only after `state.json`
  with `Disconnected` is durable. On start, a version file newer than `head`
  is an interrupted commit and is ignored.
- A hand edit of `/etc/scupper/scupper.toml` is detected (hash ≠ head),
  ignored and alerted. `scupper config load /etc/scupper/scupper.toml` turns
  it into a version deliberately, so "who changed what" stays answerable.
- Schema evolution: daemons read schema N and N−1; `scupper config migrate`
  writes a new version in schema N. Old binaries refuse newer schemas.
- At boot an invalid or missing applied version leaves the gateway closed.

### Operator-side secret references (ADR 0023)

Gateway-side secrets (`wg0` key, provider keys, credential URLs) are the
root-only files above. Every secret the **operator** supplies on the Mac
(cloud API token, an imported provider file's key when piped, a webhook URL
being added) is given as a reference and resolved just in time:

A reference has the generic form `scheme:rest` (or `scheme://rest`). The
scheme selects a **backend**; backends sit in a registry, so a new store is
one new backend, not a change to every command that takes a secret.

Built-in backends in R1:

| Reference | Resolution |
|---|---|
| `pass://vault/item/field` (**primary**) | exec Proton Pass `pass-cli` to read that field (an `item view <ref>`-style call; exact command and output format: V-19), with `PROTON_PASS_AGENT_REASON` set to the command (e.g. `scupper gateway create`), since recent `pass-cli` versions require a reason for audited reads. A minimum `pass-cli` version is pinned and checked (`pass-cli --version`) before use |
| `keychain:service/account` | exec `security find-generic-password -s service -a account -w`. An unsigned CLI gets the legacy "allow" dialog, not per-use Touch ID (that would need a signed app with entitlements) |
| `env:VAR` | environment variable |
| `file:PATH` | regular file owned by the caller with mode 0600, else refused |
| (none) | hidden interactive prompt, TTY only; without a TTY: refuse, exit 1 |

**Command-defined backends** cover any other store (1Password, Bitwarden,
gopass, HashiCorp Vault, a custom script) without code changes. They are
declared in the Mac-side config and register their scheme:

```toml
# ~/.config/scupper/mac.toml
[secrets.backends.op]            # makes op://... references available
command = ["op", "read", "op://{ref}"]
timeout = "60s"                  # interactive unlock (Touch ID) allowed

[secrets.backends.bw]            # bw:item-id
command = ["bw", "get", "password", "{ref}"]
```

Rules for command backends: `command` is an argv list, never run through a
shell; `{ref}` (the part after the scheme) is substituted as exactly one
argument and is validated (no NUL, no leading `-`); the secret is stdout with
one trailing newline trimmed; non-zero exit, empty output or timeout is an
error showing the backend name, exit status and at most the first line of
stderr (never stdout); the child inherits the TTY so the store can prompt;
its environment is minimal (`PATH`, `HOME`, `USER`, `LANG`, `TERM`, the
variables the backend entry lists in `pass_env`, and `SCUPPER_SECRET_REASON`
with the scupper command), so cloud tokens and other credentials in the
caller's environment are never passed on. **Never as root:** secret
resolution of any kind refuses to run when the effective uid is 0, and no
root process (the Mac helper, `sudo scupper …`) reads
`~/.config/scupper/mac.toml`. Command backends are refused unless
`mac.toml` is owned by the invoking user and not group- or world-writable. Built-in
schemes cannot be overridden by a config entry; an unknown scheme is an
error listing the known ones. 1Password is shipped as a documented example
of a command backend rather than a built-in.

Each reference resolves only through its own backend: if `pass-cli` is
missing, too old or not logged in, resolution fails with an actionable
message (`pass-cli is not logged in; run: pass-cli login`) and **never falls
back silently** to another backend. Example:
`scupper gateway create --provider digitalocean --token pass://Infra/digitalocean/token`.
`scupper secret check REF` dispatches by reference form: a bare basename
(`[a-z0-9][a-z0-9-]{0,62}`, no colon) checks gateway files; `scheme:` or
`scheme://` selects operator-side backend lookup. Backend lookup is not
implemented in M2: it prints that limitation and exits 1. Once implemented,
operator-side lookup resolves a reference and prints only whether it
worked and the value's length, never the value.

Reference strings are not secret and may be stored in Mac-side config
(`~/.config/scupper/mac.toml`). Values are held only in memory
(`Zeroizing`), never written to config, events, logs, process arguments or
the gateway; backend children receive the reference, never a value, and the
value is read from their stdout.

```rust
pub struct SecretRef { scheme: Option<String>, rest: String }   // None = prompt
pub trait SecretBackend: Send + Sync {
    fn scheme(&self) -> &str;                                     // "pass", "keychain", ...
    fn resolve(&self, r: &SecretRef, cx: &ResolveContext) -> Result<Secret, SecretError>;
}                                                                 // Secret: Zeroizing, no Debug/Serialize
pub struct SecretRegistry { backends: BTreeMap<String, Box<dyn SecretBackend>> }
// built-ins: ProtonPass, Keychain, Env, File, Prompt; config: CommandBackend { argv, timeout }
pub enum SecretError { UnknownScheme { scheme: String, known: Vec<String> }, NotLoggedIn { backend: String, fix: String },
                       ToolMissing { tool: String }, ToolTooOld { tool: String, min: String },
                       NotFound(String), Refused(String), Failed { backend: String, status: Option<i32>, stderr_head: String },
                       Timeout { backend: String }, Io(String) }
```

`FakeBackend` serves fixed values in tests; parsing of reference strings and
command-backend argv substitution are pure functions with unit and property
tests (no shell injection, exactly one argument per `{ref}`).

### Config bundle (fast rebuild)

`scupper config bundle [-o FILE]` (any transport) writes a tar of all
versions, their meta files, `head` and `state.json` (selection), plus a
`MANIFEST` with sha256 of each file. It never contains `secrets/`, keys or
event logs; export fails if any file outside that list is requested.
`scupper install --bundle FILE` restores it (§15). Import extracts into a
fresh staging directory with an exact member allow-list (`MANIFEST`, `head`,
`state.json`, `versions/NNNNNN.toml`, `versions/NNNNNN.meta.json`), regular
files only (no links or devices), no member path with `..` or a leading `/`,
at most 16 MiB in total and 1 MiB per file. Every hash and every version is
validated before anything moves into `/var/lib/scupper/`. The Mac agent stores a
copy after every `ConfigCommitted` event (§14).

---

## 9. DNS forwarder (ADR 0005, 0006)

**An embedded forwarder in `scupper-edge`, not a resolver.** It relays
queries to the active exit's provider DNS (Proton `10.2.0.1`, which also
applies the provider's filtering), over UDP and TCP, with a small in-memory
cache.

- **Listen:** `10.99.0.1:53` and `[fd00:99::1]:53` (UDP, TCP) with
  `IP_FREEBIND`, so it can start before `wg0` has addresses. nft `input`
  admits port 53 only from client tunnels. nft redirects every client port-53
  packet, to any destination, here.
- **Upstream:** sockets created in the namespace, not bound to a device: they
  follow the namespace default route, i.e. the active exit. The upstream
  addresses are the active exit's `dns`, received from scupperd through a
  long-poll subscription `DnsUpstream{exit, servers, generation}`; on a new
  generation edge flushes its cache. Every upstream query and cache
  insertion carries the generation it was sent under; a response from an
  older generation is discarded, never cached or returned. If scupperd is
  unreachable, edge keeps the last upstream and re-subscribes every 5 s; on
  reconnect it compares generations and flushes on any difference. The DNS
  self-test and `check` stage 7 compare edge's generation with scupperd's.
- **No leak by construction:** the process has no uplink (T). With all exits
  down, upstream sends fail and clients get SERVFAIL.
- **No logging:** no code path writes query names. Errors are counted by kind
  (`timeout`, `servfail`, `refused`, `malformed`).
- **Parsing:** `hickory-proto` validates messages; malformed queries are
  dropped and counted. Limits: 512-byte UDP answers unless EDNS, TCP 64 KiB,
  max 256 in-flight queries, 2 s upstream timeout, cache ≤ 10 000 entries,
  TTL capped at 1 h, no negative caching beyond 60 s. No DNSSEC validation
  (the provider's filtered answers pass unchanged, V-12).
- **Protocol behaviour (specified and unit-tested):** a response is accepted
  only on the socket the query was sent from, from the upstream address and
  port queried, with the same transaction ID and question (RFC 5452
  matching); each upstream query uses a fresh random ID and source port;
  cached answers are served with the TTL reduced by their age; a truncated
  UDP answer is retried over TCP; EDNS options and the DO, AD and CD bits
  pass through unchanged; the client's transaction ID is restored on the
  reply.
- **Firefox DoH canary:** queries for `use-application-dns.net` (every record
  type) are answered locally with NXDOMAIN and never forwarded. Firefox then
  does not switch on DNS over HTTPS by itself and keeps using the gateway
  resolver (the provider's DNS and filtering). This does not affect DoH that
  a user has enabled explicitly; Chrome and Safari do not check the canary.
  Operator note: set the browser's "secure DNS" to off or to the system
  resolver. DoH still travels only through the tunnel and a VPN exit (no
  leak), but it bypasses the gateway resolver and the provider's filtering.
  Unit test: a canary query of each type yields NXDOMAIN with no upstream
  send; behaviour test L54.
- **DoT/DoQ:** TCP 853 rejected with RST, UDP 853 with ICMP port-unreachable,
  so clients fall back to port 53 immediately. **DoH cannot be forced** and
  still leaves only through the VPN.
- **Fallback:** if the forwarder slips, dnsmasq in the namespace
  (`server=10.2.0.1@ex-…`, `nftset=` for R2) is the documented substitute,
  without changing the ruleset.
- **R2:** per-domain routing parses answers and adds A/AAAA records to nft
  sets with timeouts, so domain policy chooses among exits only.

---

## 10. Control plane and API authentication

### Transports

| Transport | Endpoint | Identity |
|---|---|---|
| Local | Unix socket `/run/scupper/control.sock`, 0660 `root:scupper-admin`, newline-delimited JSON | `SO_PEERCRED`: uid 0, or a uid whose group list contains `scupper-admin` (looked up with `getgrouplist`, since `SO_PEERCRED` carries only the primary gid) = admin |
| Edge | Unix socket `/run/scupper/edge.sock`, 0660 `root:scupper-edge` | `SO_PEERCRED` uid = `scupper-edge`; only the edge operation set: forward an authenticated tunnel request with its device principal, the `DnsUpstream` subscription, the verdict/metrics snapshot |
| Tunnel API (M5b) | HTTP/1.1 + JSON, edge, `10.99.0.1:7380` and `[fd00:99::1]:7380`, inside the namespace | WireGuard source address + device token |
| SSH (break-glass) | `ssh root@<public address> scupper remote`, request as JSON on stdin | sshd on the host, untouched by scupper |

There is **no SSH inside the tunnel** (ADR 0008): sshd stays in the host
namespace, so `ssh 10.99.0.1` does not work after the move to the netns
layout. The CLI uses the API; SSH goes to the gateway's public address.

**Remote command construction.** OpenSSH joins the remote command and its
arguments with spaces and the remote shell parses the result, so separate
local arguments give no remote argument boundary. Every SSH call therefore
runs exactly one fixed command, `scupper remote` (built from constants
only), and sends a bounded (1 MiB) JSON request `{op, args, request_id}` on
stdin; key material for `exit import` follows as a length-prefixed field of
the same stream. The gateway validates the operation and its arguments with
the same types as the local socket. Tests feed quotes, newlines, `$(…)`,
backticks, leading hyphens and malformed identifiers through every
operation.

M2 fresh-host exception: deploy uses one constant shell dispatcher that executes
`/usr/local/bin/scupper remote` when installed, or a constant Python 3 bootstrap
otherwise. Both receive the same bounded JSON envelope on stdin. The bootstrap
accepts only prepare/stage, verifies the archive and its complete manifest before
writing members, and never installs configuration or starts services. Python 3
is required only on a fresh host. M2 release archives use deterministic stored
DEFLATE blocks in gzip (larger archives, no compressor-version dependency);
`MANIFEST` hashes all payload members, excluding itself. M2 has no edge binary.

### API authentication (ADR 0007)

1. **WireGuard identity.** Edge maps the connection's source address to
   exactly one device (WireGuard guarantees a source inside a peer's
   AllowedIPs was sent by that peer's key). Unknown source → 403.
2. **Device token.** `Authorization: Bearer <token>` on every request except
   `GET /v1/health`. 32 random bytes, base64url, generated on the device;
   the gateway stores only its sha256; compared in constant time. This
   defends against any web page in the Mac's browser sending requests to
   `10.99.0.1` (CSRF, DNS rebinding).
3. **Host check.** `Host` must be the literal tunnel address (with port).
   No CORS headers; `OPTIONS` preflights are refused.
4. **Trust boundary.** Edge forwards authenticated calls to scupperd with an
   asserted principal `Device{id, user}`; scupperd accepts assertions only
   on the edge socket. **scupperd decides what a tunnel principal may do**
   (ADR 0029): the operational set (status, check, events, metrics, connect,
   disconnect, exit selection, apply of head, low-risk config changes,
   deploy confirmation) and never a high-risk change (§8), whatever edge
   asserts. A compromised edge, or a stolen token used from the device, can
   disrupt service or choose among configured exits, but cannot add a
   device, change an exit's endpoint or keys, or redirect alerts. Edge is
   unprivileged, holds no keys and is hardened.
5. **No TLS.** WireGuard provides confidentiality and peer authentication.
6. **Authorization.** `Principal → User → Role {Admin, User}`; R1 has one
   admin. R2 users may read their own devices and events and choose exits
   within their group's allowed list.
7. Request limits: 1 MiB body; 16 concurrent connections, two of them
   reserved for `check`, `connect`/`disconnect` and deploy confirmation;
   deadlines per endpoint: 10 s by default, 35 s for `events?wait=30s`, 45 s
   for `check` (a full fresh check). Mutations carry a client-generated
   `request_id`; scupperd keeps the last 256 ids with their results for
   10 min and answers a repeat with the stored result instead of executing
   it again.

### API (all under `/v1`, `schema: 1` in every response)

| Method, path | CLI |
|---|---|
| `GET health` (no token; returns only `ok`: edge is alive, nothing more) | – |
| `GET ready` (200 only while scupperd is alive and its last verdict is 0 and < 30 s old; else 503 with the reason) | – |
| `GET status` | `status` |
| `GET check` (fresh probes run by scupperd; `503 supervisor_unavailable` if scupperd is dead) | `check` |
| `POST connect`, `POST disconnect` | `connect`, `disconnect` |
| `GET rules`, `GET rules?diff=1` | `rules` |
| `POST apply {dry_run}` | `apply` |
| `GET exits`, `GET exits/{id}`, `POST exits/{id}/use {mode: prefer\|pin}`, `POST exits/auto`, `POST exits/{id}/test` | `exit …` |
| `GET config`, `GET config/versions`, `GET config/versions/{n}`, `POST config {parent, toml, reason}`, `POST config/rollback {to}` (low-risk changes only, §8), `GET config/bundle` | `config …` |
| `GET events?since=&kind=&wait=30s` (long-poll) | `events` |
| `GET alerts`, `POST alerts/test {sink}` | `alerts …` |
| `GET metrics` (Prometheus text, token required) | – |
| `POST deploy/{id}/confirm` (accepted only while `pending.json` names that id; M6) | `deploy`, `upgrade` |

Secrets are never accepted or returned by any route. `exit add`/`import`,
`device add`/`remove`, token rotation and every other high-risk change are
local-socket operations; the CLI sends them over SSH by itself (it does not
try the API first), so they work the same from the Mac as long as
break-glass SSH works.

### CLI transport selection

`--via auto|local|api|ssh[=HOST]`, default `auto`: the local socket if
present, else the tunnel API (1 s connect timeout), else SSH to the
configured public address. Fallback to SSH happens **only when the API is
unavailable before the request was delivered** (connect failure, connect
timeout, `503 supervisor_unavailable`), **never on 401/403**. If a
mutation's response is lost after the request was sent, the CLI does not
replay it over SSH; it asks for the outcome by `request_id` (over SSH if
needed) and reports it. The CLI always reports the transport it used (stderr
line; `transport` field in `--json`).

---

## 11. CLI

Global flags: `--via`, `--json`, `--gateway ID`, `--quiet`, `--no-color`
(implied when stdout is not a TTY), `--yes`.

```
scupper                                 bare: short status summary with next-step hints
├── status [--watch]                    human overview; exit 0 if rendered, 1 if no transport works
├── check                               verdict = exit code (0-5, §12)
├── connect [EXIT]                      clear Disconnected (optionally prefer EXIT), wait ≤ 10 s for handshake + route;
│                                       0 on success, 3 if not ready in time
├── disconnect                          route unreachable, exits down, persisted; prints "traffic is now blocked"
│                                       only after verifying the closure in the kernel (§12)
├── rules [--diff]                      print the rendered ruleset; --diff against live
├── apply [--dry-run]                   converge to head config (atomic ruleset, ordered plan)
├── exit
│   ├── list                            "Name [id]", health, handshake age, RTT median/p95, failure rate (1 h), v6, position, active marker
│   ├── show EXIT                       adds probe and RTT history
│   ├── use [EXIT] [--pin]              prefer (failover allowed) or pin (fail closed if it dies)
│   ├── auto                            back to configured order
│   ├── test EXIT [--speed]             run probes now; --speed: bounded throughput test through that exit only
│   ├── add [FILE | - | --clipboard | --paste | --from REF] [--name N] [--id ID] [--position P]
│   │                                   from the Mac: parse a provider wg-quick file locally, upload the key over
│   │                                   SSH only, add the exit in a new version, verify, offer to delete FILE
│   ├── import FILE [--name N] [--id ID]  same, run on the gateway itself (file already there)
│   ├── rename EXIT NEW_NAME
│   ├── move EXIT --position P          change failover order
│   ├── enable EXIT | disable EXIT
│   └── remove EXIT                     delete the key file, new version; reminds to revoke at the provider
├── device
│   ├── list
│   ├── add ID --public-key KEY --address4 A [--address6 A] --token-sha256 HEX
│   └── remove ID
├── config
│   ├── show [--version N]
│   ├── edit                            $EDITOR on a temp copy; validate; commit
│   ├── set KEY VALUE
│   ├── load FILE [--reason TEXT]
│   ├── validate [FILE]
│   ├── history
│   ├── diff A [B]
│   ├── rollback N
│   ├── migrate
│   └── bundle [-o FILE]
├── events [--since DUR] [--kind K] [--follow]
├── alerts
│   ├── list
│   └── test [SINK]
├── dns status
├── repair status | clear [--reason TEXT]   show or clear the quarantine latch (§7)
├── install [--plan | --check] [--bundle FILE] [--uplink IF] [--exit-file FILE --exit-id ID]...
├── deploy <GATEWAY> | --host ADDR [--binary FILE] [--confirm-timeout DUR]   (from the Mac, §15)
├── upgrade [GATEWAY] [--version V]     fetch release + checksum, then deploy
├── gateway
│   └── create --provider digitalocean [--region R] [--size S] [--name N] [--token REF]
├── secret
│   ├── check REF                       bare REF: gateway files; scheme: or scheme://: operator backend (not implemented in M2, exit 1); ok + length only
│   ├── set url REF [--replace]          gateway: hidden URL prompt or one stdin line; root only
│   ├── set telegram REF [--replace]     gateway: hidden bot token + visible chat id, or two stdin lines
│   ├── list                            gateway: names, kinds, modes, referenced by any committed version; root only
│   └── backends                        list built-in and command-defined schemes
├── version
├── completion SHELL
├── mac                                 (macOS builds only)
│   ├── app status [APP]                transmission | qbittorrent; bind/profile match/tunnel up or down
│   ├── app bind APP [--address A]       pin to tunnel IPv4 (Transmission IPv6 ::1); --profile FILE (default ~/.scupper/scupper0.conf)
│   ├── app unbind APP                  restore saved app preferences; app must be quit
│   ├── setup | join | leave | status | uninstall | selftest   M5a; helper contract in §14
│   ├── trust add [--current] | trust rm NAME | trust list     M5b
│   ├── enroll --gateway HOST           M5b: generate device key + API token locally, register over SSH
│   └── agent install | uninstall | run  M5b: per-user LaunchAgent
└── (hidden) boot | probe … --json | deliver …      used by units and scupperd
```

**Current platform boundary (M2).** `version` and `--version` print the same
CLI package version and succeed on every platform. `deploy` is an operator-side
command, available on Linux and macOS. The implemented `mac app status`,
`mac app bind` and `mac app unbind` commands are exposed only by macOS builds.
Gateway adapters are Linux-only: `status`, `check`, `connect`, `disconnect`,
`rules`, `apply`, `exit`, `config`, `alerts`, `secret`, `repair`, `install`, and
the hidden `remote`, `boot`, `probe`, `canon` and `deliver` helpers. On other
platforms gateway commands fail with a platform-unavailability error. Remote
API/SSH transports for the general gateway commands, completion, and commands
in the tree without an M2 implementation remain later milestones.

`alerts test` never reads stdin to select a sink. Without SINK, one configured
sink is selected automatically; zero sinks reports how to add
`[alerts.sinks.<name>]` to a configuration file and load it with
`scupper config load <file>`; multiple sinks are listed
with the instruction `scupper alerts test <sink>`.

**Exit names.** Commands that take `EXIT` accept the `id` or the `name`,
case-insensitively (`zurich`, `Zurich`, `ch1`); on a TTY a unique prefix
also matches and an ambiguous one lists the candidates; without a TTY only
an exact id or name is accepted. Human output shows `Zurich [ch1]`; JSON,
events and metrics carry both `id` and `name`, and anything stored
(policy, events, metric labels) uses the immutable `id`, so a rename never
breaks history or dashboards.

**Adding an exit (`exit add`).** Run on the Mac. The provider's wg-quick
configuration can come from any of these sources; none requires saving it
to a file first:

| Source | How |
|---|---|
| `FILE` | a downloaded `.conf` |
| `--clipboard` | read the system clipboard directly (macOS pasteboard; Linux Wayland/X11 when available) |
| `--paste` | hidden paste prompt: terminal echo off, input ends at end-of-file (Ctrl-D) or after the `[Peer]` section is complete, so the key never appears on screen or in terminal scrollback |
| `-` | standard input, e.g. `pbpaste \| scupper exit add -` or from another tool |
| `--from REF` | a whole configuration stored in a secret store, e.g. `pass://VPN/ch-1234/config` |
| (none, on a TTY) | asks which source to use; offers the clipboard when it holds something that parses as a wg-quick configuration |

**Handling of the private key, whatever the source.** The configuration is
held only in memory (`Zeroizing` buffers, at most 16 KiB, larger input is
refused before parsing); it is never written to a temporary file, never
passed as a process argument, never logged, and never part of an error
message: parse errors name the section and key and replace any value of
`PrivateKey` or `PresharedKey` with `<redacted>`. The `Debug` output of the
parsed type redacts both fields too. When the source was the clipboard,
after a successful add the command offers to clear it, and clears it only
if the clipboard still holds the same content (compared by hash), so it never
wipes something copied in the meantime. It warns once that clipboard
history tools and Universal Clipboard (Handoff) may already have copied the
content to other places scupper cannot clear.

**Validation (pure parser, before anything is sent).** Exactly one
`[Interface]` and one `[Peer]`. `[Interface]`: `PrivateKey` (base64 that
decodes to exactly 32 bytes; the derived public key is shown as a
fingerprint so it can be matched with the provider dashboard), `Address`
(one IPv4 host address, at most one IPv6 host address), `DNS` (literal IPs
only); optional `MTU` within 1280-1500. `[Peer]`: `PublicKey` (32 bytes),
`Endpoint` (literal IP and port; a host name is refused, since the gateway
resolves nothing at boot), `AllowedIPs` exactly `0.0.0.0/0` and optionally
`::/0` (an exit must be able to carry everything), optional
`PersistentKeepalive`, optional `PresharedKey` (32 bytes, handled like the
private key). Refused: `PostUp`, `PreUp`, `PostDown`, `PreDown`, `Table`,
`SaveConfig`, `FwMark`, `ListenPort`, unknown keys, duplicate keys, a
second peer, and a private key or peer public key already used by another
configured exit. Provider comment lines (Proton writes the server name, e.g.
`CH#1234`) seed the suggested `id` (`ch-1234`) and `name` (the country,
editable), both validated against the id and name grammar before use;
NetShield level and IPv6 presence are shown. The summary shown for
confirmation never contains the private key.

**Transfer and activation.** The private key is sent **only over SSH** (as
a field of the `scupper remote` request on stdin, §10), never through the
API, never as a process argument; the gateway re-validates the whole
configuration with the same parser, writes the key to
`/etc/scupper/secrets/wg/exit-<id>` (0600, written to a temporary file in the
same directory, fsynced, then renamed) and creates the new config version
whose exit entry references it. The exit is then brought up (hot or cold per
position and `policy.standby`) and verified (handshake, route probe, exit
IP); if verification fails, the user is asked whether to keep the exit
disabled or remove it, and the key file goes with a removal. When the source
was a file, the command finally offers to delete it, since it holds a
private key. `exit remove` deletes the gateway key file and reminds the
operator to revoke the configuration in the provider dashboard (no provider
API in R1).

Tests: parser unit and property tests (every refused key, size limit,
duplicates, a private key never present in any `Display`, `Debug` or error
string for arbitrary inputs); the clipboard is behind a `Clipboard` trait
with a fake; the "clear only if unchanged" rule has a unit test; an
integration test checks that no file under the temp directory and no process
argument ever contains the key during `exit add`.

```
$ scupper exit add --clipboard
  Found: Proton CH#1234 · endpoint 203.0.113.10:51820 · NetShield 1 · IPv4 + IPv6
  Key fingerprint: public key k3Vq…9fQ= (compare with the provider dashboard)
  Name [Switzerland]: Zurich
  ID [ch-1234]:
  Position: 1) primary  2) standby  3) last   [3]: 2
  Upload key to gw1 over SSH and add as config v44? [Y/n]
  ✓ Zurich [ch-1234] added (v44), handshake 2s, exit IP verified
  The clipboard holds a private key. Clear it now? [Y/n]

$ scupper exit list
  POS  EXIT                    STATE     HANDSHAKE  EXIT IP          FAMILY
  1  * Zurich [ch-1234]        active    12s        203.0.113.77     v4+v6
  2    Amsterdam [nl-0042]     standby   18s        verified 2m ago  v4
```

Mutation commands return 0 when the operation completed, 1 on error.
`check` is the only health verdict. Human output is for reading; `--json`
is versioned (`schema`) and covered by golden tests.

M2 human `check` output is one verdict line including the applied config
version and warning count, followed by one `warning:` line per warning on
stdout. Local observation and daemon socket responses use the same renderer.
`status` renders sections for the verdict, every configured exit (id,
interface, latest handshake age, observed endpoint and public key), clients
(name, handshake age and public key), client routes, forwarding, and
supervisor/daemon state. Missing observations are explicitly marked; future
handshakes say `in future`, and an absent handshake says `never`. Public keys
are base64. Client roaming endpoints are redacted; exit endpoints are visible.
`status` returns 0 when it renders a report, including an observation error;
`check` preserves the verdict codes in §12 and returns 1 for observation errors.

**M2 health JSON (schema 1).** `check --json` emits the existing full Report
object, identically for socket and local checks: `schema`, `verdict`,
`warnings`, `at` (Unix seconds), and `config_version`. Verdicts and warnings
retain the core externally tagged enum representation (for example
`{"Protected":{"exit":"ch1","exit_ip":"203.0.113.77"}}`); no human text is
used as a machine discriminator. Errors use
`{"schema":1,"error":{"stage":null,"message":"..."}}`, with the stage enum
name in place of null when known.

`status --json` emits `schema`, `report` (Report or null), `error` (null or
`{stage,message}`), `observations`, `exits`, and `clients`. When configuration
cannot be loaded, it emits the same schema/error envelope as `check`.
Observation fields are `topology`, `selection`, `active`, `defaults`,
`handshakes`, `forwarding`, `routes`, `exit_probe`, `standby_probe`, `dns`, and
`supervisor`. Probe stages use null for unrequested, `{"ok":VALUE}` for an
observation (including negative facts), and `{"error":"..."}` for an error.
`selection` and `active` retain their core enum encoding. Routes are null or
an ordered array of `{client,v4,v6}`, whose family values retain the core
`{"Ok":ANSWER}` / `{"Err":ERROR}` encoding. Topology retains namespace
identity, link/address inventory, public peers, ruleset comparison and
violations; its namespace is `{"present":{"device":N,"inode":N}}`,
`"missing"` or `"wrong_inode"`, and ruleset is `"exact"`, `"missing"`, or
`{"differs":{"live":[...],"want":[...]}}` (SHA-256 byte arrays).
Forwarding retains numeric sysctls, hardening findings, quarantine, listener,
sockets and client handshakes. All public keys, including handshake map keys,
are base64 strings. Handshakes are `"never"` or `{"at":UNIX_SECONDS}`.
Supervisor is null or an object with `state` equal to `alive`, `dead`, or
`not_required`; alive also has `iteration_age_seconds` and `netns` identity.
Exit rows have `id`, `interface`, `public_key`, `handshake_age` and `endpoint`
(null when unobserved); client rows have `name`, `public_key`, `handshake_age`.
The age strings are informational; scripts use the observation timestamps.
Object field order is not significant. Golden fixtures cover both human views
and JSON field shapes. Debug representations are not part of either interface.

```
$ scupper check; echo $?
protected via ch1 (exit IP 203.0.113.77), config v43, 0 warnings
0

$ scupper status
gateway gw1 · config v43 applied · scupperd up 3d4h · via local
verdict      PROTECTED via ch1 (exit 203.0.113.77)
kill switch  netns scupper: wg0, ex-ch1, ex-nl1; ruleset = v43
exits      * ch1  healthy  handshake 41s  path ok 3s   exit-ip ok 22s  v4+v6
             nl1  healthy  handshake 18s  path ok 12s                  v4
selection    auto (ch1, nl1), failback manual, standby hot
client mac   handshake 12s, route v4 via ex-ch1, v6 via ex-ch1
dns          forwarder ok, upstream 10.2.0.1 via ex-ch1
alerts       phone ok, chat ok · heartbeat ok 14s ago
```

M1 implements exactly v1's six commands (`status check connect disconnect
rules apply`) and exit codes 0-4; `connect`/`disconnect` start and stop
`wg-quick@proton0` as v1 does.

### Interactive use: helpful, never required (M5b for the full set)

Rules:

| Rule | Behaviour |
|---|---|
| TTY detection | colour, tables, prompts, pickers and live redraw only when the relevant stream is a TTY; `NO_COLOR` and `--no-color` respected |
| Piped output | stable plain text (one record per line, tab-separated columns), no colour, no prompts |
| Machine output | `--json`, versioned by `schema`, never interactive |
| Flag equivalence | every interactive step has a flag equivalent; a fully flagged command never prompts |
| Confirmations | `--yes` skips them. **Without a TTY and without `--yes`, a command that needs confirmation refuses with exit 1** and says which flag to add; it never guesses |
| Exit codes | unaffected by interactivity; `check` never prompts |

Features:

| Feature | Detail |
|---|---|
| Bare `scupper` | short status summary (verdict, active exit, config version, transport) plus next-step hints, e.g. `not joined: run scupper mac join` |
| Pickers | a missing required argument on a TTY opens a filterable list: `exit use` (exits with health and handshake age), `exit show/test`, `config rollback` (versions with actor, time, reason), `config diff`, `alerts test`, `mac trust rm`. Without a TTY: usage error (1) |
| Confirmation with preview | `disconnect` ("all client traffic will be blocked until `scupper connect`"); `exit use --pin` ("if EXIT fails, traffic is blocked, no failover"); `config rollback N` (diff head → N); `apply` (config diff and ruleset diff, plan steps) |
| Guided `install` | detect interfaces and the uplink, propose values, import the provider file, show the plan, confirm. Same result as `install --uplink … --exit-file … --yes` |
| Guided `mac enroll`, `mac trust add --current` | show what will be generated or trusted (fingerprint), confirm |
| `config edit` loop | `$EDITOR` on a temp copy → validate → on error show it and reopen → show diff → confirm commit and apply |
| Live views | `status --watch` (redraws every 2 s on a TTY; prints one block per change when piped), `events --follow` (JSON Lines with `--json`) |
| Actionable errors | every error names the failed object and a suggested command, e.g. `key file /etc/scupper/secrets/wg/exit-ch1 has mode 0644; fix: chmod 600 /etc/scupper/secrets/wg/exit-ch1` |
| Completions and man pages | `scupper completion SHELL` with dynamic candidates for exit ids, device ids, sinks and config version numbers (from the local socket or API, with a 300 ms budget, falling back to static); man pages generated at build time |

Crates (chosen):

| Crate | Use | Why, and what was not chosen |
|---|---|---|
| `clap` (derive) + `clap_complete` | parsing, static and dynamic completions | one source of truth for the command tree |
| `clap_mangen` | man pages from the same definitions | no hand-maintained pages |
| `dialoguer` (with `fuzzy-select`) | prompts, confirmations, filterable pickers | synchronous like the CLI, small; `inquire` has richer widgets that are not needed |
| `anstream` + `anstyle` | TTY-aware colour that strips styling when piped | already in clap's tree, so no new dependency |
| `comfy-table` | tables on a TTY | handles widths and wrapping; piped output bypasses it |
| (none for progress) | `connect`/`apply` waits print one updating line on a TTY | `indicatif` not needed for waits of ≤ 10 s |

A full-screen TUI stays R2+.

---

## 12. Health model, verdicts, exit codes

### Exit codes (ADR 0009)

| Code | Meaning | Verdict | From |
|---|---|---|---|
| 0 | protected and connected, every stage verified | `Protected` | M1 |
| 1 | usage or internal error, or a required observation failed | (error) | M1 |
| 2 | **unprotected**: topology or ruleset differs from policy, or exit IP is an uplink address | `Unprotected` | M1 |
| 3 | degraded: path closed or unusable for availability reasons | `Degraded` | M1 |
| 4 | failing closed: no healthy exit, pinned exit down, admin disconnected, failover in progress | `FailClosed` | M1 |
| 5 | data path verified as for 0, but scupperd is not alive (no failover, repairs, alerts, heartbeat) | `Unsupervised` | M2 |

Exit 0 means the gateway side is verified and there is no unrecovered reset
obligation. It does not mean clients are served. An upstream drop of the
WireGuard UDP port, a lost gateway→client path, sleeping devices, and clients
that never recover after their lease all give 0 with warnings. Client
reachability is covered by the Mac's own check.

Scripts that page on any non-zero code page on 5; that is intended.

A down or positively absent client link cannot return 0 or 5. It returns 3
`ClientSideBroken(LinkDown)` (“degraded: client link down”), while effective
quarantine or administrative disconnect retains its closure verdict. This client
ingress diagnosis precedes ordinary exit availability failures. Known
containment violations and required-observation errors still take precedence.

Client readiness is independent of reopening the protected data path. A client-link
bounce clears WireGuard sessions even when handshake timestamps and counters
survive; a reboot or recreation also loses the peer endpoints. Recovery is passive:
client endpoints are never persisted or restored, and the gateway does not contact
an address learned from disk.

`/var/lib/scupper/client-sessions.json` is a bounded version-3 record bound to
both the gateway public identity and a randomly provisioned gateway incarnation.
It contains public peer keys, boot identity/interface index and namespace identity,
per-peer reset generations, authenticated activity leases, full-resolution counter
baselines, a commit sequence, complete-sample timestamps, and observation gaps.
It never contains session/private keys, endpoints, receiver indices or raw dumps.
Version 2 and other unsupported records are unavailable on upgrade. Root restoring
an older valid snapshot, or deleting history and restoring an older valid history
with its incarnation file, is undetectable.

A NEW installation commits EMPTY history with a `never_served` marker and a new
incarnation before service starts. This marker survives arbitrarily long install
delays. Check never creates history. With `require_daemon=true`, boot leaves the
client device down while EMPTY is present. The first daemon start (or the
check-only lab's sampler)
durably consumes EMPTY before clients can serve. Failed consumption prevents
opening the device. Daemon initialization does not raise the client device.
After observing safety, the planner raises it through `before_client_link_up`
and `before_up`; session-only readiness 3 does not gate this repair. A device
previously lowered for containment stays down until the planner permits LinkUp.
With `require_daemon=false`, boot deliberately opens a fresh installation without
a daemon: it first durably retires EMPTY to Unavailable, then runs `before_up`
before raising the client device. This is the explicit exception to D1's
planner-only opening rule; boot has already verified containment. Without a
sampler, check remains session 3 indefinitely. A later daemon cannot mistake this
history for never-served EMPTY. Daemonless boot also durably quarantines any
invalid history before its opening hook, including corrupt records and seals
rejected after a key change or clock rollback. No sampler is needed to reopen.
Retirement runs in a storage worker with a five-second caller deadline and gets
one bounded retry on failure, including session-lock contention and delayed
storage. If both attempts fail, boot fails visibly with clients closed; EMPTY
must be durably retired before serving. If the opening hook still leaves a seal
or EMPTY blocking service, daemonless boot fails the links step after lowering
wg0, so the unit cannot report successful startup with clients permanently down.
CLI-local initialization never consumes EMPTY, and its planner cannot raise a
device while EMPTY is still present. The exception
applies to boot, including a daemon rebuild that invokes boot with
`require_daemon=false`. CLI-local apply and rollback leave EMPTY untouched.
Install upgrades and repair never provision EMPTY. The daemon
may reconstruct missing, corrupt, stale or identity-mismatched history, but it
must collect 180 seconds of complete samples first. There is no handshake shortcut
and no deadline repeatedly recomputed by check. A sampler that never succeeds
therefore never ages into 0. Damaged/future EMPTY tokens are durably quarantined
before serving, so a later clock correction cannot make them reusable.

Session sampling has its own lightweight thread and its own lock, independent of
the reconciler's writer, ticks, repairs, admin operations and outbound probe gate.
It starts an observation every **5 seconds**. The telemetry child is bounded to
3 seconds; freshness permits **10 seconds of collection/commit/scheduling slack**,
for a **15-second threshold**. A 20-second reconciler tick or writer hold does not
block sampling. The worker starts before startup resumption observations and
updates its verified held namespace/configuration through a channel, retaining
its cadence across reattachment. Missed slots are never backfilled. Missing the next 5 s slot explicitly opens
a gap even inside the 15 s freshness slack. Sampler/storage overruns are
honest gaps; they are not described as guaranteed sampling. The worker serializes
sequence-numbered durable commits; older sequences cannot replace newer evidence.
The startup writer remains held through route-switch recovery, sampler attachment
and handoff observation, before readiness or a control-plane verdict is published.
Sampling continues through alert/audit shutdown until daemon exit.
A failed or late checkpoint never advances freshness: timestamps name observation
time, not eventual write completion. Commit fences reject a missed five-second
slot or changed invalidation token before rename and again after directory sync.
A runtime sequence marker prevents check from using a renamed sample before its
directory sync and commit checks finish. The telemetry child runs outside the
session lock. Its starting record sequence
and invalidation token must still match under the lock before load/merge/commit;
an intervening reset or seal discards the old observation. Ordinary lock collisions
with a newer writer discard a sample without opening a needless reconstruction gap.
A blocked sample write retains only the session lock. Opening and post-down
hooks share a five-second total deadline for telemetry, lock wait and persistence.
The pre-containment hook synchronously publishes a runtime invalidation token
before starting durable work. Assuming normal tmpfs latency for that synchronous
/run I/O, it then waits at most 150 ms for its worker. The worker retains the
normal 4.5-second deadline for session-lock acquisition and durable down-intent
persistence even after the caller returns. Its own token
transition preserves healthy history; a later invalidation fences both durable
commits and runtime fallback publication. Under the session lock, containment also
skips its save if another writer already committed its token: a later link_down
has saved the intent, before_up has superseded it, or a sampler has accounted for
the transition. Absent session-lock contention, a normal delayed save therefore
keeps the reset baseline path instead of opening a 180-second reconstruction gap.
If another writer commits first, the token transition may open that gap.
Accepting containment means readers are non-ready, not that the save has already
finished. A permanently stalled save remains non-ready. Neither session-lock
contention nor durable disk work can postpone LinkDown by seconds. Probe hooks reserve three seconds of their five-second
budget for the child, skip the lock entirely when no probe is pending, and skip
without invalidating readiness on a lock timeout. Probe timeouts are returned
and logged. Retained pending work can be retried and is not counted as missed.
If the worker already committed the pending-bit consumption, the caller uses the
reserved child budget to send even after the persistence deadline. A commit
that finishes after the caller abandoned the opportunity is counted as missed.
The missed counter is process-local and logged, rather than exported as a metric. Storage workers own their lock and are deliberately abandoned rather
than joined when I/O stalls. Repeated
lifecycle operations during permanently stalled storage can accumulate abandoned
workers and notifiers; a single long-lived storage worker remains future work.
The original deadline and invalidation token fence rename and directory-sync
completion, so an abandoned writer cannot later commit readiness. While LinkUp
waits, a runtime opening marker withholds readiness. A failed/contended write may
allow LinkUp only after a verified runtime invalidation guarantees non-ready
readers; if notification or sealed-marker consumption cannot be guaranteed, it
fails closed. An otherwise valid future seal is refused while it could still
become valid. A fresh live-UP client observation proves an unconsumed seal
obsolete, even if the device ID was reused: the sampler quarantines it under
its lock before checking the seal fence. An OpeningLive timeout also writes a
runtime seal-obsolete marker. Readers reject the seal and the next opening or
sample quarantines it even if wg0 went down before another live-UP observation.
Containment also sets this marker without reading disk, covering an external
raise followed by DOWN before any sampler or opening hook observed live-UP.
A new clean-stop attempt clears this boot-local marker before saving its seal;
failure to clear aborts sealing. The marker does not survive reboot, so a reboot
after an external raise and unrecorded client activity can consume an obsolete
seal; an external DOWN that bypasses containment also leaves no marker.
Reconstruction still needs the full 180-second sampling horizon; peer recovery needs post-baseline authentication.
Runtime fallbacks always contain Unavailable history and an open observation
gap; removing a durable record cannot expose a Ready fallback. Live-seal
quarantine and daemonless retirement still remove the older fallback before
renaming damaged durable history, discarding it before reconstruction. Marker refusal
and history failure never prevent containment.
Startup EMPTY consumption and clean-stop sealing still require durable completion
before their service/marker claims can be made. Dropping a sampler requests stop
without joining its possibly blocked thread; the owner lease excludes replacement
workers until it actually exits. Failed sampler startup retries at most every
15 seconds rather than every reconciler tick.

Every complete sample contains every configured peer exactly once. Partial samples
and failures record failure time without renewing any lease or `renewed_at`.
Complete samples use mode 0600, same-directory temporary files, two file fsyncs,
atomic rename and directory fsync. At 5-second cadence this deliberately accepts
roughly 51,840 sync operations a day; renewal-only rewrites are not skipped.
Runtime fallback evidence exposes failed storage, and never substitutes for valid
reboot history. If durable and fallback writes fail, the commit barrier or a verified
invalidation withholds old Ready evidence. If neither notification reaches readers,
the writer retires both readable history copies as damaged history; a failed LinkUp
notification still refuses reopening. Read-only check always reads telemetry, including for empty
history, and never writes history or sends probes.

Activity leases expire 180 wall-clock seconds after qualifying authentication.
Their original deadlines survive restarts, retries and downtime. Probes and
handshake responses never renew them; expiry is not recovery. Live missing peers
remain required and retain their leases. Configured peers absent from valid
history are not required. Required peers without current-generation recovery give
`ClientSessionsReset`; expired unconfirmed peers retain a warning.

A clean data-path stop (`boot --clean-stop`, the net unit's stop operation) runs
only during system shutdown. A three-second `systemctl is-system-running` query
must return exactly `stopping` (with its documented nonzero status); a failed or
other-state query skips teardown. Manual `systemctl stop/restart scupper-net`
preserves the device and the contract that stopping never tears protection down.
If a shutdown transaction is cancelled after clean-stop deletes the device,
clients remain down until scupper-net and scupperd are started again.
The net unit explicitly conflicts with and orders before `shutdown.target` because
`DefaultDependencies=no` omits those default edges. Shutdown ordering stops
scupperd first; supervisor and sampler owner leases plus the global writer and
session locks prove both workers quiescent before teardown. Final-sample token
invalidation races retry collection within the original five-second budget;
persistent contention refuses the marker. The final seal rechecks the token after
delete, so a last-moment invalidation still refuses the marker honestly.
The shutdown path lowers the client device, verifies it is quiesced, commits its
final complete counters,
deletes the client device and confirms absence, then writes a single-use marker
bound to that incarnation, device identity and final sample sequence. Containment
remains loaded. Any failed proof or write prevents a marker. A sealed marker is
an immutable authoritative checkpoint: sampler, lifecycle and same-sequence writes,
and runtime invalidation, are fenced until `before_up` consumes it. It contains
no /run invalidation token. Readers recognize it before runtime fallback or token
mismatch processing. Readers, writer fences and `before_up` share one predicate
validating the sequence, live gateway key/incarnation, internal namespace/device
binding, final complete sample, clock and peer lease invariants. Consumption always
rebaselines against the live device; the marker's binding protects its internal
consistency, not continuity with the next device. An invalid marker (including a
backward clock step or changed client tunnel key) is renamed as damaged history
and requires 180 seconds of complete samples; it never fences reconstruction.
A sampler fenced by a valid seal reports that fact as a failed sample in its log.
Losing /run at
reboot therefore cannot discard it. The next boot consumes the marker durably
before raising clients, evaluating freshness at the stop time. Leases still age
across downtime and retain their original deadlines.
Boot keeps the client device down while the planner quarantine latch is set,
including a latch found only in the repair checkpoint. Explicit administrative
apply may reopen as part of its verified latch-clear transaction. Daemonless boot
may retire EMPTY only when `require_daemon=false`; this grants no session readiness
and does not bypass quarantine.
Ordinary daemon stop/restart preserves verified safe kernel state, including
an already lowered client device; initialization never force-raises it and cannot
claim clean-stop history. Stop classifies each safety check as SAFE, UNSAFE or
UNKNOWN from this tick's evidence. A closed gate or down client is SAFE for that
check, but the inet ruleset (including IPv6), routing and every other check must
also be SAFE, with no outstanding mutation that could reopen traffic. An unrelated
UNKNOWN never suppresses a known-unsafe finding. With UNKNOWN and no UNSAFE check,
only observation helpers are drained for three seconds; timed-out reads are killed
and reaped with a separate one-second budget. Once they are reaped, **one** complete
safety re-observation gets a shared three-second budget for all sequential reads.
SAFE exits without kernel mutation; still UNKNOWN contains. An unreapable kernel
helper prevents that re-read and keeps safety UNKNOWN. Normal ticks still contain
one Unknown inventory tick immediately.

Containment is non-cancellable by stop, including pending event-journal records.
A planned latch first creates a presence-means-latched marker on /run, then
synchronously closes forwarding and finishes all remaining containment (including
tc-hook removal, foreign-link handling, containment LinkDown and conntrack flushing).
Only then does it persist the latch with a three-second I/O budget and emit planned events,
before any restore group. No durable latch-storage wait precedes containment,
whether forwarding closure succeeds or fails: forwarding zero alone cannot stop a
tc redirect. Client LinkDown still runs session-state hooks: the pre-down fence can
wait about 150 ms, and post-down tracking can wait about five seconds on sampling
and storage. The tracking wait follows the link-down command (which can fail);
later containment, including conntrack flushing, can wait behind these hooks. Restore-group LinkDown
belongs after durable latch storage. A failed pre-storage conntrack flush is
recorded, independently closes client ingress and blocks later Stop-policy work,
but still runs latch persistence and planned alerts; the post-load flush retains
Stop policy.
Marker failure is recorded and never blocks containment. Restore-group link
hardening stays after link creation; a post-load conntrack flush is repeated when
the ruleset load invalidates the pre-storage flush. Startup honors the marker before
any reopening, even if the original bypass has disappeared. Only confirmed durable
latch persistence or explicit administrative clearance removes the marker. Timeout
and a still-pending earlier write both recreate it on the caller. Persistence
failure records "latch not durable" independently of containment success and still
tightens. A late storage worker retains its writer lock and
helper ownership until it finishes; no next daemon/admin can race its write.
A restore/reconfigure already in progress can complete within its tick deadline,
but LinkUp/forwarding reopen only after fresh, positively SAFE prerequisites.
UNKNOWN preserves containment. A pending route-switch flush remains durable debt.
Ingress-quarantine resolution is committed only after a complete verified lift,
serialized with the stop flag; stopping never commits a resolve.

`scupperd.service` uses `KillMode=mixed`, no `ExecStop` (TERM is the synchronous
graceful path), and `TimeoutStopSec=270s`. Signal handling, resolve commits, and
helper admission share a lock. TERM closes admission for notification and probe
helpers and cancels in-flight notification process groups. Those helpers never
participate in the pre-read drain; they remain owned and are reaped during final
cleanup within their original helper timeout. Heartbeat/admin checks use Probe
admission, so TERM prevents a new check from joining the read drain. Final client telemetry remains admitted as
Observation until final helper admission closes. Alerts raised during stop are
journaled for delivery by the next process; a final stop has no immediate delivery.
STOPPING=1 is sent on TERM and
WATCHDOG=1 continues during the bounded stop sequence, reporting lifecycle
progress independently of data-plane health. The notifier covers final cleanup.

The longest reachable bounded path is 40s for a current mutation and session hooks,
6s for its following safety observation, one fixed 150s emergency-stop budget, 31s for final
non-kernel-helper reaping, and 6s for audit/session cleanup: 233s, plus 37s margin.
The active-tick containment prefix and an already started restore are bounded by
per-operation and tick deadlines; the fixed emergency-stop budget includes the 3s read drain, 1s kill/reap, whole 3s re-read,
bounded 3s latch writes, and containment. At 120s optional bypass cleanup stops;
mandatory ingress/gate closure uses the remaining 30s. Neither the fallback boundary
nor the final deadline is renewed on recovery. The injectable monotonic clock
exercises this fallback without sleeps. The main PID and supervisor lease remain
alive through helper reaping; systemd's final timeout handles uninterruptible kernel
sleep rather than an early main exit silently killing unfinished helpers.

Ingress inventory quarantine has its own event/alert identity, separate from the
persisted latch. It fires immediately and resolves only after a complete verified
lift with client output available. A disconnected gateway or unavailable exit keeps
the incident active; startup publishes a resolved state only after that same lift.
Overlapping ingress and latch incidents therefore cannot resolve one another.
Failed safety reads record the namespace, interface where relevant, command stage
(link inventory, qdisc, filter parent, sysctl or ruleset), and failure type, without
command output.
A daemon stop samples the last partial interval,
waiting for the session lock and retrying a superseded observation once within a
shared five-second deadline; a timeout or abrupt process death can still lose
unsampled activity. After timeout the worker may briefly outlive the supervisor
lease, but its deadline and generation fences still reject late commits.
Normal sampling freshness applies.
An outstanding `down_since` makes checks and cached Status non-ready
immediately, including before the next sampler observation. Sealing also publishes
non-ready cached Status immediately. A complete sample observing a DOWN client
records an intent even if no lifecycle hook ran; the next UP observation must reset. Identity, UP state and continuous counters
cannot exclude a down/up bounce. On observing a live UP device with an abandoned
intent (or a recorded down state), the sampler applies reset semantics: bump peer
generations, set leased peers RequiredPending with their original deadlines,
and establish new handshake/counter baselines. Clearing the intent and normalizing
`record.down` commit atomically with that reset. Ordinary activity cannot extend a
pending lease; only post-baseline recovery can restore readiness before expiry.

A backward wall-clock step makes history unavailable, including a small step.
A forward jump can expire leases/gaps early; this wall-clock model cannot tell it
from elapsed time and retains unconfirmed warnings. Gaps longer than 15 seconds
are recorded with start/end times and retained through 180 seconds of complete
sampling after resumption, even without a rebuild and even if peers authenticate.
This retains the conservative N1 policy: counters cannot exclude an unobserved
external down/up. Check independently detects stale tracking. Setting
`require_daemon=false` only changes supervision: without this sampler it continues
to report session 3 indefinitely. The check-only lab explicitly provisions through
the install provisioning API and runs the same sampler. Its check-only harness
activates EMPTY before boot; product startup boots first, then activates the daemon.
Daemon and systemd labs cover that product order. The systemd lab's simulated
reboot explicitly injects only the `stopping` query result after stopping both
units; all final sampling, teardown, sealing and strict Reset waits stay real.

Lab recovery waits retry only code 3 with a session-only Degraded verdict
(`ClientSessionsUnknown`, `ClientSessionsReset`, or `ClientSessionTelemetryUnknown`)
and exclusively session warnings, following `Report::session_only`. Every other
verdict returns immediately to the row's existing assertion. Each successful
recovery records `session_time_to_0_ms` in the row artifact; leak and non-session
assertions retain their original requirements.

`connect` succeeds after protection and the exit path pass, including session-only
3. It returns the full actual verdict and prints, for example, “exit connected;
client session readiness unknown.” Session-only classification examines every
warning as well as the primary verdict; unrelated diagnoses disqualify it.
Status retains the session reason even when an earlier stage wins. Heartbeat sends
success only on 0. A fully verified session-only 3 sends a neutral `/log` POST
in `status_code` mode and nothing in `ok_only` mode only for reset or history
reconstruction after a start or an observation gap, classified by
`Report::session_readiness_log()`. Reconstruction requires `ClientSessionsUnknown`
with the explicit `ClientSessionHistoryUnavailable` warning and permits only that
warning plus `ClientHandshakesStale`, `IdleClientSessionsReset` and
`ClientSessionsPending`. Reset permits the latter three warnings only.
Protection and exit verification must pass, and telemetry must be valid and
current; verdict ordering (`ClientSessionTelemetryUnknown` wins first) plus the
warning allow-list enforce this. Missing peers, expired-unconfirmed sessions,
telemetry Unknown and every other Unknown cause retain ordinary reporting.
There is no local session grace: the monitor's period plus grace after the last
success bounds the continuous absence of success across restarts and repeated
resets; short recoveries to 0 can reset that timeout repeatedly. Persistent runtime
history faults are paged only by timeout; on-host `client-session-history-alert`
events remain. Ordinary heartbeat cadence/freshness gates apply to log pings as
well. See §13.


Recovery uses the netlink handshake timespec, including nanoseconds, and receive
and transmit baselines from the current generation. The stronger receipt
rule remains: a newer handshake and receive growth greater than one 92-byte
response that is not a multiple of 92. A handshake timestamp and merely nonzero
rx_bytes are insufficient; repeated gateway responses remain unconfirmed.
The independent L44 fresh-device observer reads handshake and rx from a single
`wg show wg0 dump` peer row. A nonzero handshake and rx greater than 92 that is a
multiple of 92 is ambiguous, never proof of transport. If check returns 0 on such
a sample, the observer takes up to four more samples with 50 ms pauses, requiring
a real non-multiple under the same handshake. A changed or zero handshake, absent
receipt, or exhausted retries rejects the 0. Every row logs handshake, rx and
ambiguity, including retry evidence. Bracketing check already permits transport
arriving just after check to mask a false 0; ambiguous-only retries extend this
residual by at most 200 ms of deliberate delay plus bounded wg subprocess time.
The observer remains independent of the product's recovery latch.

Ambiguous multiples of 92 conservatively remain pending. N3 residual ambiguity:
a gateway response (92 bytes) mixed with a client initiation (148 bytes) totals
240 bytes and can satisfy this rule even when the confirmation and initiation's
response are lost. The accepted client-initiated-handshake evidence can therefore
precede recovery by the client's next retry (up to about 5 seconds); it is not an
end-to-end canary. Latched recovery is never inferred from elapsed time.

L1 is in the same family as N3. The Unknown-peer shortcut accepts repeated
148-byte client initiations under the same handshake. It grants a lease and
costs the idle warning. The exit-code effect is conservative: the lease makes
a later reset report 3. Modulus rules cannot classify aggregated counter deltas.
Removing this shortcut would remove leases, so changing it must be deliberate.

L3: discarded history reports a never-recovered client as idle rather than
expired-unconfirmed. Reconstruction never gives 0 earlier than intact history:
all leases in the lost record end inside the 180-second reconstruction window.

Confirmation is monotone within an uninterrupted recovery epoch: the same gateway
incarnation, namespace, device incarnation, peer identity, generation and reset
baseline, with no counter discontinuity, lifecycle transition or invalidation.
Once a check has passed a client's session readiness, later ambiguous cumulative
receive counters cannot make that client pending again. Other readiness failures
can still prevent exit 0.

The public daemon/CLI check captures the record and opening fence before reading
live telemetry. When a peer needs live-only confirmation, check submits that exact
complete sample to a confirmation-only merge, without collecting it again. Under
the session writer lock the transaction reloads the current record, validates the
recovery epoch, requires the check and record client key sets to match exactly,
and requires handshake/rx/tx counters at least as large as stored observations.
It merges into that current record, preserving concurrent sampler accounting; it never saves the check's old whole-record snapshot. Only
peer confirmation state, observed counters, authentication/lease timestamps, the
write timestamp and commit sequence change. Sampler freshness, gaps, history,
resumption/failure timestamps and unknown horizons stay unchanged; confirmation
never publishes cached readiness. An ongoing sampler stall therefore becomes
Unknown on its original schedule, even if checks keep confirming clients. Ordinary
sampler advancement in the same epoch is allowed, but a sample older than stored
evidence is rejected without changing session history. Reset, baseline, peer,
namespace, device, opening and invalidation fence changes also reject the sample.
History without a bound gateway incarnation is left for sampler reconstruction.

A pending client with a live lease needs acknowledged durable persistence of
`Recovered`, including its exact observed sample and normal authentication lease accounting.
Lock acquisition, persistence and acknowledgement share an additional budget of
at most 500 ms, after the existing bounded telemetry collection. Timeout,
acknowledgement loss, a fence rejection or storage failure leaves session verdict
3; delayed workers retain their deadline and commit-time invalidation checks.
Unprivileged or read-only checks cannot return 0 from live-only evidence when
they cannot commit it. Idle clients without a live lease require no commit and
retain their warning-only verdict, including with read-only storage. Checks can
also return 0 using an already persisted confirmation with continuous counters.
No recovery traffic or sampler cadence extension is needed to keep a confirmed idle client confirmed. A failed save may
leave the commit barrier until the sampler repairs it; the confirmation path
never writes an unavailable-history fallback or rotates history. Corrupt durable
history is rejected even with a readable runtime fallback, leaving quarantine
and the history alert to the sampler. The sampler reaps temporary files left by
dead CLI writers while preserving files owned by live processes.

Session readiness is considered only after forwarded routes, the exit-IP probe,
and required supervisor namespace validation. Established safety violations give
2; unresolved safety evidence keeps its existing policy; existing link and exit
failures retain their order (including exit 4), then failed required supervision
gives 5, then session impairment gives 3, then Protected gives 0. Optional daemon
failure is a warning and cannot bypass unknown activity evidence. Secondary session
diagnoses remain warnings, including neutral `ClientSessionsPending` when an
earlier stage wins. Codes are never combined with a numeric maximum. A down client link retains `ClientSideBroken(LinkDown)`, with a
session warning, rather than reporting session reset as its primary diagnosis.

Each client LinkUp queues at most one small fixed UDP datagram per configured
client. Boot defers this optional probe to the daemon's next fresh verified tick,
removing the duplicate full boot observation and its placeholder uplink address.
A tick that changed links or had any step failure cannot dispatch the hook. The
persisted quarantine latch is applied before caching the observation. The planner
must verify configuration and the output path, including tc/XDP inventory, exact
peers/AllowedIPs, routes and ruleset, before output; RealKernel independently
rechecks state and rules. The child runs in the held namespace and binds both the
client interface and configured gateway tunnel source. Destinations are configured
device host /32 addresses, port 9 and fixed payload `scupper-session`. There is no
firewall exception or keepalive override. Unavailable proofs and failed sends are
logged and left to client retry, without failing boot. On a fresh device there is
no learned endpoint, so this probe cannot accelerate recovery.

L44 keeps its single canary with no retry. Its reboot regression preserves the
client's old session, starts a check/receipt observer before the rebuild, and
briefly blocks only client outer UDP to pin the false-OK window. Check must never
be 0 before new authenticated client evidence. The UDP block remains until both
the Rust sampler and the independent observer acknowledge at least one `Degraded/ClientSessionsReset` verdict before
authentication; an unrelated nonzero verdict cannot pass that assertion. Recovery
depends on the case-wide 1400 s client UDP stream to trigger a fresh handshake;
both configured peers also send recovery traffic through the entire case.
An idle keepalive-0 client alone cannot meet the budget. Recovery has a 120 s overall budget,
followed by the existing single canary (2 s per request). Residual in the observer:
its receipt bracket tolerates authentication arriving during check, but also accepts
a false 0 if authentication lands just after check and before the second receipt
read. The case JSON records both sides so that narrow race remains auditable.
Missing-history/rebuild readiness allows 240 s: 180 s complete sampling, 15 s
first-sample bound, 30 s startup/check allowance and 15 s runner slack. Both
configured clients send traffic while waiting; the final check must still be 0.
L44 bounds the blocked session-observation window at 30 s and uses a 120 s overall
budget (30 s startup, 30 s block, 15 s no-receive handshake trigger, 5 s retry,
15 s sampler bound, 20 s check and 5 s runner slack). The observer and Rust harness
use the same budget. Every applied lab nft input/file and inline
add/create/insert/replace command passes `nft -c` in its actual namespace before
application. Leak captures,
positive controls and receipt checks retain their existing requirements. L54 reads
the durable lab mount at `var-lib/scupper/client-sessions.json` and requires its
per-peer generation to increase after the injected single Unknown tick.

D2 still lowers the client link immediately on Unknown bypass inventory. It
keeps that link down across every still-Unknown tick and every plan prefix;
restoration requires known inventory and the existing reopening gates. A down
link is containment evidence, never proof authorizing local recovery output.

Ping publishes an active apply or rebuild with its source and target versions
and elapsed age. Before an apply publishes its convergence target, and during a
rebuild, Check may report `Degraded::OperationInProgress` (3). Once apply publishes
N+1 under closed gates, Check collects live kernel observations against N+1,
including the open-forwarding reattachment tail; a violation returns 2. It never
presents the old N snapshot as current. Publication is a convergence target,
not a claim that verification has completed.
The initial Ping and Check (including one retry after SupervisorUnavailable)
share one absolute 5 s deadline established before the initial Ping. The Ping
itself is capped at 2 s; its elapsed time reduces the remaining Check budget.
After an explicit Check error, a fresh Ping receives its own fixed 500 ms
allowance, even when the shared deadline has expired. No Check retry starts
after that deadline. After a local violation, the transition Ping likewise gets
500 ms; namespace retries reuse that Ping deadline rather than renewing it.
The fallback bound is 5 s plus one local check, a second local check if a
namespace retry is needed (at most two local checks total), and at most 1 s for
these two Ping allowances.
Only a Check with no reply before its deadline retains the first Ping's age
for stage 8. Explicit refusal, EOF or SupervisorUnavailable uses a fresh Ping,
with an unavailable supervisor treated as Dead.

### Check order (severity, safety before availability; costly stages run only if earlier ones passed)

| Stage | Observation | Fails with |
|---|---|---|
| 1 | netns present with expected inode; links = configured set (missing client ingress is availability drift at stage 2), all WireGuard; peers and AllowedIPs as configured; ruleset canonical-exact; RPDB = kernel defaults; tc = baseline only (§3) | 2 (`Violation`) |
| 2 | selection `Disconnected`: 4 `AdminDisconnected` only when the kernel shows the closure (both defaults `unreachable`, exit links down or without peers); otherwise 3 `DisconnectNotEffective` (the repair loop then tightens) | 4 / 3 |
| 2 | client link administratively down or positively absent: 3 `ClientSideBroken(LinkDown)`; effective quarantine or administrative disconnect takes precedence | 3 / 4 |
| 3 | the **observed** default routes (not the failover machine's intent) are `unreachable` in both families; main table = default + kernel routes only | 4 `NoHealthyExit` / `PinnedExitDown`; intent unreachable but a kernel route via an exit, or an extra route → 3 `RouteWrong` |
| 3 | active exit handshake never/stale: if another enabled exit is fresh and the active has been stale for less than `failover_grace` (default 30 s, about 2× probe detection time), 4 `FailoverPending`; after that 3 `FailoverStuck`; if no exit is fresh, 4 `NoHealthyExit` | 4 / 3 |
| 4 | forwarding = 1 for v4 (and v6 if any client has v6); with the quarantine latch set, forwarding 0 is 4 `Quarantined`. Client side: `wg0` public key = its identity's `public_key`, listen port as configured, a host UDP socket bound to it (else 3 `ClientSideBroken`); stale client handshakes are a warning only (a Mac may be offline) | 3 / 4 |
| 5 | `ip -n scupper -j route get <dst4> from <client4> iif wg0` → `dev <active exit>`; v6 likewise → active exit, or `unreachable` when the active exit has no v6 | 3 |
| 6 | exit-IP probe through the route over v4 and, when the active exit is v6-capable, over v6; on failure, one bound path probe on a standby to classify `CommonModeProbeFailure` vs `ExitProbeFailed` | 3; exit IP ∈ uplink addresses → 2 |
| 7 | the DNS self-test (§7: cache-bypassing random label, UDP and TCP, each configured listener family) gets an upstream response, and edge's upstream generation equals scupperd's (M4+) | 3 |
| 8 | scupperd alive: control-socket `Ping` answered within 2 s with last complete iteration < 30 s ago (only if `require_daemon`, M2+) | 5 |
| 9 | client session readiness, after all preceding stages including required supervision: a live required lease returns `ClientSessionsReset`; unavailable history requires 180 s of complete sampling, and stale tracking stays `ClientSessionsUnknown` through 180 s of resumed complete samples; failed check telemetry returns `ClientSessionTelemetryUnknown`; expired-unconfirmed peers warn before Protected | 3 |

M1 order (v1 layout, v1 plus the exact comparison and a config
cross-check): whole host ruleset exact, no tc qdisc or filter beyond the
baseline on `wg0` or `proton0`, and the config matches the kernel (the
uplink is the device of the host default route, `exit_addr` is assigned to
`exit_iface`, `client_addr` lies inside `wg0`'s peer AllowedIPs; validation
refuses an interface name that does not exist) (2) → handshake fresh (4) → `ip route get 1.1.1.1 from 10.99.0.2 iif wg0` =
`dev proton0` (3) → exit probe bound to `proton0` (3).
Fault-model exclusion (M1 and M2, A2): tcx BPF links (kernel 6.6+) and other
BPF attachments without a qdisc are not inventoried. The tc/XDP inventory does
not establish their absence; tunnel confinement alone does not prove quarantine,
filtering or selected-exit policy against such hooks. Backlog: add an error-aware
BPF program/link query, distinguishing enumeration failure from an empty inventory.
No tcx detection is implemented in M2.

Rules: an observation error is 1, never a safe code; a known violation wins
over an observation error. `Never` is not fresh; `Age(d)` is fresh iff
`d <= max_handshake_age`; `InFuture(d)` is fresh iff `d <= max_clock_skew`
and always adds `Warning::ClockSkew`, including beyond the skew bound,
where it is stale. `check` run locally performs every
stage itself; via the API, scupperd runs a fresh check. `status` may show
cached observations, always with their age.

`Warning::HardeningSysctl` includes a default forwarding sysctl that disagrees
with its corresponding global gate. This consistency warning applies when
the global gate is either open or closed. Hardening restoration failures do
not override a successfully verified forwarding-gate result; subsequent
observations retain the hardening drift for repair and warnings.

**Coverage.** A gateway `check` = 0 states that the gateway side works:
containment, the exit path, the gateway's DNS and the listening side of the
client tunnel. It cannot prove that a client reaches the gateway (a cloud
firewall can drop UDP 51820 before the host); that is shown by client
handshake ages, by the Mac's own checks (§14) and by deploy confirmation
(§15).

### Types

```rust
pub type Probe<T> = Result<T, ProbeError>;

pub enum Handshake { Never, At { unix_secs: u64 } }
pub enum HandshakeAge { Never, Age(Duration), InFuture(Duration) }
impl Handshake {
    /// Pure. Freshness rule (above): InFuture(d) is fresh only if d <= max_clock_skew,
    /// always with Warning::ClockSkew; beyond the bound it is stale.
    pub fn age_at(&self, now_unix_secs: u64) -> HandshakeAge;
}

pub enum RulesetObs { Exact, Missing, Differs { live: Sha256, want: Sha256 } }

pub struct TopologyObs {
    pub netns: NetnsObs,                       // Present { inode } | Missing | WrongInode
    pub links: Vec<LinkObs>,                   // name, kind, up, addresses
    pub peers: BTreeMap<Ifname, Vec<PeerObs>>, // public key, allowed ips, endpoint (no keys)
    pub ruleset: RulesetObs,
    pub extra_rules: Vec<String>,
    pub tc_hooks: Vec<Ifname>,
}

pub struct Observations {
    pub topology: Option<Probe<TopologyObs>>,
    pub selection: Selection,
    pub active: RouteTarget,
    pub handshakes: BTreeMap<ExitId, Handshake>,
    pub forwarding: Option<Probe<Forwarding>>,
    pub routes: Option<Vec<(ClientAddr, Probe<RouteAnswer>)>>,   // Dev(Ifname) | Unreachable
    pub exit_probe: Option<Probe<IpAddr>>,
    pub standby_probe: Option<Probe<()>>,
    pub dns: Option<Probe<()>>,
    pub supervisor: Option<Supervisor>,        // Alive { iteration_age } | Dead | NotRequired
}

/// Staging lives in the pure core: what to observe next, or the verdict.
pub enum Next { Topology, Handshakes, Forwarding, Routes, ExitProbe, StandbyProbe, Dns, Supervisor,
                Done(Result<Report, CheckError>) }
pub fn next(obs: &Observations, cfg: &HealthConfig, now: UnixTime) -> Next;

pub enum Verdict {
    Protected { exit: ExitId, exit_ip: IpAddr },
    Unprotected(NonEmpty<Violation>),
    Degraded(Degraded),
    FailClosed(FailClosed),
    Unsupervised { exit: ExitId, exit_ip: IpAddr, why: SupervisorFault },
}

pub enum Violation {
    NetnsMissing, NetnsWrongInode, ForeignLink(Ifname), LinkKind(Ifname),
    PeerDiffers { ifname: Ifname }, RulesetMissing, RulesetDiffers { live: Sha256, want: Sha256 },
    ExtraPolicyRule(String), TrafficControlHook(Ifname), ExitIpIsUplinkAddress(IpAddr),
    ConfigMismatch(String),                    // M1: config disagrees with the kernel
}
pub enum Degraded {
    FailoverStuck { exit: ExitId, fresh_standbys: Vec<ExitId> },
    ForwardingDisabled,
    RouteWrong { client: ClientAddr, got: RouteAnswer, want: RouteTarget },
    DisconnectNotEffective,
    OperationInProgress { from: u64, to: u64 }, // snapshot transition; no kernel comparison
    ClientSideBroken(ClientFault),             // wg0 absent/down, key, listen port or host socket
    ClientSessionsReset,
    ClientSessionsUnknown,
    ClientSessionTelemetryUnknown,
    ExitProbeFailed(ProbeError),               // the probe ran and the path failed (not a local setup error)
    ExitProbeImplausible { ip: IpAddr },       // exit IP cannot be a public exit address
    CommonModeProbeFailure,
    DnsFailed(ProbeError),
}
pub enum FailClosed { AdminDisconnected, NoHealthyExit, PinnedExitDown(ExitId), FailoverPending { from: ExitId },
                      Quarantined { reason: RepairKind } }
pub enum Warning {
    StandbyUnhealthy(ExitId), ClockSkew, KeyFileMode(PathBuf), HardeningSysctl(String),
    HostForwardingOn, LegacyUnitEnabled(String), RepairSuppressed(RepairKind), DaemonDead,
    ClientHandshakesStale, IdleClientSessionsReset, ClientSessionsPending,
    ClientSessionPeerMissing, ClientSessionTelemetryUnavailable,
    ClientSessionsExpiredUnconfirmed, ClientSessionHistoryUnavailable,
}
pub struct CheckError { pub stage: Stage, pub source: ProbeError }   // exit code 1

pub struct Report { pub verdict: Verdict, pub warnings: Vec<Warning>, pub at: UnixTime, pub config_version: u64 }

impl Verdict {
    pub const fn exit_code(&self) -> u8 {
        match self {
            Verdict::Protected { .. } => 0,
            Verdict::Unprotected(_) => 2,
            Verdict::Degraded(_) => 3,
            Verdict::FailClosed(_) => 4,
            Verdict::Unsupervised { .. } => 5,
        }
    }
}
```

The v1 verdict table ports 1:1 as tests; the bug-4 case (route via `eth0`,
bound probe succeeded) stays a named test.

---

## 13. Events, metrics, alerts, heartbeat

Local `Repair` events include an optional `object` containing the interface name
for link create, reconfigure, up, down, per-link forwarding and tc operations.
Non-link repairs omit it; older records without this field remain readable.
Interface names are operational identities and are not projected into alert payloads.

### Event log (ADR 0019)

- Append-only JSON Lines, `/var/lib/scupper/events/YYYY-MM.jsonl`, 0640
  `root:scupper-admin`, `fsync` per event. Retention: 13 months or 100 MB.
  journald holds operational logs; the event log is the audit record.
- Line: `{seq, at, kind, actor, gateway, config_version, data}`; `seq` is
  monotonic per gateway and persisted.
- Kinds: `ConfigCommitted{version,parent,sha,reason}`, `ConfigApplied`,
  `ApplyFailed`, `Failover{from,to,cause}`, `Failback`,
  `FailClosedStarted{reason}`, `FailClosedEnded{duration}`,
  `ExitHealthChanged`, `DriftDetected`, `Repair{kind,class,result}`,
  `RepairSuppressed`, `VerdictChanged{from,to}`,
  `CheckVerdictChanged{from,to,reason}`, `AdminAction{command}`,
  `DaemonStarted{version}`, `Boot{result,step}`, `SinkFailed`,
  `HeartbeatFailed`, `PersistenceFailed`.
- `actor`: `Daemon | Local{uid} | Device{id,user} | Boot`.
- **Privacy by type:** no variant has a destination, domain or traffic field;
  a test serializes every variant and checks the field set.

### Metrics (edge `/metrics`, tunnel only, token required, M5b)

`scupper_verdict{kind}`, `scupper_exit_up{exit}`, `scupper_exit_active{exit}`,
`scupper_exit_handshake_age_seconds{exit}`,
`scupper_exit_probe_latency_seconds{exit,probe}`,
`scupper_exit_bytes_total{exit,dir}`, `scupper_client_bytes_total{device,dir}`
(both from `wg show transfer`), `scupper_failovers_total`,
`scupper_fail_closed_seconds_total`, `scupper_repairs_total{kind}`,
`scupper_forward_dropped_packets_total`, `scupper_dns_queries_total{result}`,
`scupper_alerts_total{sink,result}`, `scupper_heartbeat_last_success_timestamp`,
`scupper_observation_age_seconds`, `scupper_supervisor_up`,
`scupper_exit_rtt_seconds{exit}` (summary: median, p95),
`scupper_exit_probe_failures_total{exit,probe}`.
Labels are bounded (exit, device, kind); never destinations (I5).

Freshness: edge serves the verdict it last received from scupperd together
with its age. After 30 s without a fresh one it reports
`scupper_verdict{kind="unknown"}` and `scupper_supervisor_up 0`; a stale
healthy verdict is never exported as current. `GET /v1/health` means only
"edge is alive"; readiness is `GET /v1/ready` (§10).

### Alert sinks (R1 set)

| Sink | Transport |
|---|---|
| `ntfy` | HTTPS POST; ntfy's email forwarding covers email |
| `webhook` | HTTPS POST JSON, presets `telegram`, `pushover`, `generic` (template per preset) |
| Prometheus | scraped from `/metrics` |
| macOS notification | M5a: minimal helper failure notification into the user session; M5b: full Mac agent notifications (§14), not pushed by the gateway |

No native SMTP sink.

On Linux gateways, `scupper secret set url REF [--replace]` reads a URL
from a hidden TTY prompt or one stdin line (at most 4 KiB, excluding the
optional final newline). It uses the same validation as delivery, including
the config HTTPS/no-userinfo check and the delivery parser: port 443 only,
DNS-style hosts (no IPv6 literals), no fragments, and an ASCII request target
of at most 2044 bytes, reserving four bytes for heartbeat verdict or `/log` suffixes.
`scupper secret set telegram REF [--replace]` reads a hidden bot token followed by a visible chat id, or two stdin lines.
Tokens have a decimal bot id, a colon and at least 35 URL-safe characters;
chat ids are decimal with an optional leading minus, or `@channelname`
(ASCII letters, digits and underscores). The assembled URL is also capped
at 4 KiB and must pass the same delivery validation. Neither command accepts
values in arguments or the environment. For a remote hidden prompt use
`ssh -t`; non-TTY input prints a warning before reading. Redirect a protected
file into stdin instead of placing a value in a shell command. Core dumps
are disabled before reading secret bytes. Hidden prompts restore terminal
settings on cancellation and on SIGTERM, SIGHUP or SIGINT, then re-raise
external termination signals. Inherited ignored signals remain ignored.

Both commands require root, validate the reference basename, and durably
write `/etc/scupper/secrets/url/REF` (root 0600; directories 0700) through
confined directory descriptors and the shared temporary-file, fsync, rename,
directory-fsync writer. Existing files require `--replace`; replacement
refuses symlinks, special files and unsafe ownership or modes. The shared
WireGuard replacement writer also requires an effective-owner-owned regular
0600 destination. Confirmation
shows only the ref and `https://example.com/…`, or
`telegram bot 0000… chat @fake_channel`, never the URL path/query or token.
Root, basename, directory and destination checks run before prompting; the
writer lock covers those prechecks, is released throughout input, and is
reacquired with the standard five-second bound for the write. Directory and
destination checks, including `--replace`, are repeated under that lock before
cleanup and writing. The current config head alone determines the next step: `scupper alerts test SINK` for each matching sink,
or heartbeat use at its next interval. Refs absent from head point to
`scupper config edit`. An unreadable or unparsable head makes the hint
unavailable but does not block storage; old versions are not parsed for this
hint. Before writing, the locked URL writer removes only its own
`.scupper-<pid>-<counter>.tmp` regular, owned 0600 files older than this run.
Other entries remain untouched. If rename succeeds but directory fsync
fails, the command reports that the secret was written and durability is
not confirmed.

`scupper secret list` shows names, kinds, modes and whether any committed
config version references each file, without reading contents. If config
references cannot be inspected it prints `referenced=?`. Unsafe file type,
owner or mode gets an `unsafe` marker; stray entries get a fix hint and are
skipped as secret references.
`scupper secret check REF` with a bare basename uses the daemon's resolver
for URL files and its confined file reader for WireGuard files, printing
only ok and value length after checking both kinds if the same basename
exists in both. It opens each reference directly, so unrelated stray
entries cannot break a check. Scheme references select the operator-side
lookup described in §11 (not implemented in M2; exit 1).
Both gateway inspection commands also require root.

Telegram uses the JSON object `{"text": ...}`. Store the bot token and chat ID
only in the local secret URL, with path `/bot<token>/sendMessage` and query
`chat_id=<id>`. The Pushover Message API documentation (checked 2026-11-11)
requires POST body parameters; a query-only JSON convention is not assumed to
work. Keep its `token` and `user` in the local secret URL query. Only the exec
child moves those two parameters into an `application/x-www-form-urlencoded`
body with `title`, `message`, and `priority`, removing the query from the request
target. Public payloads, the child protocol excluding its URL, journals, argv,
environment and diagnostics never contain those credentials. No live service
credentials are used by the tests.

The alert projection is an explicit closed table. Raw observations never imply
an Unprotected verdict. Each Critical condition is an independent state machine:
duplicate Firing observations while active are ignored, and recovery closes only
its matching key. An intervening ObservationError neither fires nor resolves it.

| Audit transition | Key | Severity | Lifecycle / matching recovery |
|---|---|---|---|
| `FailClosedStarted(NoHealthyExit or PinnedExitDown)` | `fail_closed` | Critical | Firing; `FailClosedEnded` resolves |
| `FailClosedEnded` | `fail_closed` | Critical | Resolved, only for an active incident |
| startup `FailClosedState` / `QuarantineState` | matching Critical key | Critical | State observation; healthy resolves only an owed Firing |
| fresh full-check `CheckVerdictChanged` to Unprotected (ruleset differs, foreign link/tc hook, peer differs, exit IP equals uplink address) | `unprotected` | Critical | Firing; next Protected verdict resolves |
| fresh full-check verdict changes to Protected, including after ObservationError | `unprotected` | Critical | Resolved, only for an active incident |
| quarantine latch set (`QuarantineChanged(true)`; legacy `FailClosedStarted(Quarantined)`) | `quarantine` | Critical | Firing; latch clearing resolves |
| `QuarantineChanged(false)` after durable clear / verified apply | `quarantine` | Critical | Resolved, only for an active incident |
| `Failover` | `failover` | Warning | Firing |
| `Failback` | `failover` | Warning | Resolved |
| `RepairSuppressed` | `repair_suppressed` | Warning | Firing |
| successful `Repair` | `repair_suppressed` | Warning | Resolved, only after suppression |
| `PersistenceFailed` | `persistence` | Warning | Firing |
| recovered event-log `Boot` | `persistence` | Warning | Resolved |
| `Flapping` | `flapping` | Warning | Coalesced Firing summary |
| any `DriftDetected` object/reason, observation errors, probe failures/setup failures, lock timeouts | none | none | Audit only; never Unprotected |
| administrative disconnect, other verdicts and other audit kinds (including `SinkFailed` / `EventSkipped`) | none | none | No alert; no recursive failure storm |
| explicit `alerts test` request | `test` | Info | One real attempt, bypassing minimum severity |

Payload keys, states and severities use explicit `snake_case` serialization.
Resolved duration uses the monotonic incident age (or the known FailClosed
duration or audit timestamp difference if larger). Critical recoveries use ntfy priority 4 / Pushover priority 0;
Critical Firing uses priority 5 / 1 respectively.

Containment drift repaired within a tick may produce only an audit `Repair`,
without an Unprotected alert, before the next fresh full check (at most 60 seconds).

**Delivery** (ADR 0018): workers start with the daemon and synchronize on every
iteration, including incomplete iterations. They consume only the event log's
fsync watermark, keeping per-month byte offsets and doing no reads when that
watermark has not advanced. Undecodable committed records produce `EventSkipped`
and advance the scan, without terminating the worker. If persistence fails (for
example, disk full), alert delivery stops with it, including Persistence warnings.
The warning is also emitted to stderr/journal. The external heartbeat is the
required backstop for this log-first failure mode.

Each sink has a versioned durable journal at
`/var/lib/scupper/sinks/<name>.cursor`, containing scan position, at most 64
pending notifications, bounded per-key incident state, bucket state and public
success/failure status. A new or renamed sink starts at the current persistent
fsync watermark, plus one synthetic Firing for each currently active Critical
condition. It never delivers historical transitions. Missing cursors have the
same semantics. A corrupt/unsupported journal is renamed to one bounded
`.corrupt` slot and rebuilt using those same current-state semantics. Status
listing marks an unavailable row without failing other rows. Workers supervise
local I/O failures with exponential backoff, recording `SinkFailed` with
`AlertPersistence` when possible; the tick thread performs no delivery I/O.

A Critical Resolved is owed only when the matching Firing was delivered or
queued; an absent delivered state means Resolved. A queued Firing may collapse
to one summarized Resolved while its sink is unavailable. On worker startup,
Critical state is rebuilt through the incident coalescer and compared per key
with delivered and genuinely queued state. An unmatched historical recovery
never creates an obligation. Startup observations use distinct `FailClosedState`
and `QuarantineState` events; they resolve only incidents already owed, while
`FailClosedEnded` remains a real transition with measured duration.

Durable queued alerts remain deliverable even if the restarted process never
observes their key again. Only newly reconstructed historical Firing snapshots
wait for a fresh process observation (through its committed sequence), and that
wait is bounded to 120 seconds across worker restarts. A healthy observation
cancels an unobserved historical snapshot without an unsolicited recovery. Once
first attempted, a snapshot becomes owed, including after a timeout or restart;
a healthy observation then retains its recovery.

Initial fail-closed qualification after cold start or Disconnected → Auto/Prefer/Pin
has a 60-second window, configured by `[policy] initial_qualification_seconds`
within 30..=300 seconds. This policy value drives both health exemption (§6)
and Critical emission, independently of configured alert sinks. The Critical
fires once if qualification remains closed strictly beyond this window,
by the next failover tick. A previously healthy exit going down, quarantine,
and all exits becoming unconfigured bypass this window. During qualification,
all candidates Down bypasses it only for faults the window cannot explain:
link/peer loss after readiness was observed, missing keys, or a handshake fresh
inside the window becoming stale. No handshake or a retained handshake at or
before the window start keeps an Unknown exit Unknown, as does link/peer absence
before readiness, regardless of cause. These exemptions expire at window + one tick;
they do not depend on kernel handshake retention across link down/up. Healthy
connect and clean restart within the window emit no incident notifications.
An Unknown exit qualifies from fresh handshake and probe evidence. It never forwards on this allowance alone;
containment stays closed until qualification succeeds.

**Ordering and suppression:** delivery is at least once for admitted alerts;
a crash between delivery and acknowledgement may duplicate one. Retained
notifications preserve order within each key; deferred Critical transitions
collapse to current state as described below. Among ready keys, Critical precedes non-Critical;
held non-Critical resolutions never block other keys. Thus Failover → Failback
(held) → all exits down delivers the Critical before the held Failback. Non-Critical
incidents coalesce for ten minutes (one immediate Firing, counted Resolved after
the window; active incidents may repeat once per window). Critical transitions
bypass that hold, while still deduplicating active incidents.

Each sink has separate Critical and Warning/Info token buckets, each with burst
5 and one token refilled per 300 seconds. Warnings cannot consume Critical
allowance. Critical bypasses coalescing but not its own bucket: a refusal defers its latest
state, never discards it. Each Critical key retains the latest Firing/Resolved
state, timestamp, duration and count, plus its last delivered state. Pending
transitions for a key collapse to that latest state; when it already equals the
last delivered state no delivery is owed. As tokens become available, owed
Critical state precedes all non-Critical notifications. Non-Critical refusals are
dropped and counted. Suppression is summarized by the next admitted real notification; explicit tests
neither carry nor clear that summary.
Retries consume no further tokens. Queue overflow evicts the oldest non-Critical
item first. At most one pending state per Critical key keeps the queue and
journal bounded under a storm, including sink outages and permanent failures.

All bucket, coalescing, retry and give-up clocks are monotonic; wall time is for
display only. Persisted monotonic ages are rebased conservatively if a new clock
origin precedes the stored origin. Retry backoff is 5 seconds through 15 minutes,
measured from the failure's completion. Failure lifetime is per sink: after
24 hours of continuous real-alert failures, one `SinkFailed(AlertGiveUp)` settles the non-Critical backlog
and the sink enters a 15-minute retry cadence until success. Local secret,
account, exec and protocol failures emit an immediate, specific `SinkFailed`;
permanent HTTP rejection has its own reason. These also enter the slow cadence,
without one failure event per queued alert.

Explicit Info tests use unique durable requests and individual receipts, sharing
the real worker with a separate allowance, never the alert bucket. A test failure
never starts or advances the real-alert give-up clock. Each test performs a real
attempt even during slow retry; success clears failure state and releases queued
Criticals. The CLI waits up to 60 seconds and returns zero only
for delivery; permanent/transient/configuration failure, suppression and timeout
return nonzero with a value-free reason. Concurrent requests cannot overwrite or
acknowledge each other. Pending requests and retained receipts are capped at 64
per sink; consumed receipts are removed by the CLI. Timeout writes a cancellation
marker, removes the request/receipt, and prevents late acknowledgement. Workers
honour cancellation and garbage-collect receipts after ten minutes.

The namespace lab checks exact ordered deliveries per sink (allowing only
adjacent retransmissions of the same sequence), runs client canaries including
the alert endpoint during all-exits-down, and validates generic, ntfy and
Telegram wire payloads. Testing builds alone may shorten the coalescing hold;
the lab uses 120 seconds (a 300-second case estimate, with the shard self-check
bound to CI's 60-minute leaktest command timeout and a five-minute setup/cleanup
allowance). The Warning coalescing/restart phase completes before inducing the
outage, so repair warnings cannot spend its summary allowance. Outage paths retain
exact ordered assertions; genuine repair suppression warnings are allowed separately.
Pure worker tests verify that held resolutions cannot block Critical. Production
always uses ten minutes.

### External heartbeat (dead-man switch), M2

Covers "the gateway (or scupperd) is dead", which no on-host alert can.

- Every `heartbeat.interval` (default 60 s; validated range 10 s to 1 h), after a complete iteration that ran a
  full check (all stages, fresh), scupperd starts a `scupper deliver
  heartbeat` child that requests the configured URL via the uplink.
- Only healthchecks-compatible services are supported (`kind =
  "healthchecks"`): the service must alert when pings stop and must
  interpret `/<code>`. ntfy and plain webhooks have no dead-man behaviour
  and are rejected for the heartbeat.
- `report = "ok_only"` (default): ping **only** when the verdict is 0; otherwise send
  nothing (healthchecks-style services alert when pings stop).
  `report = "status_code"`: append the exit code (`<url>/<code>`, the
  healthchecks convention, where 0 = success and non-zero = failure), except
  that a fresh session-only 3 classified by `Report::session_readiness_log()`
  sends a POST to `<url>/log` with fixed plain-text body
  `code=3 reason=ClientSessionsPending` and a trailing newline. The classification
  is either `ClientSessionsReset` or `HistoryReconstructing`. Protection
  and exit verification must have succeeded, and telemetry must be valid and
  current; verdict ordering (`ClientSessionTelemetryUnknown` wins first) plus the
  warning allow-list enforce this. Reset allows only `ClientHandshakesStale`,
  `IdleClientSessionsReset` and `ClientSessionsPending` warnings. History
  reconstruction after a start or an observation gap requires
  `Degraded::ClientSessionsUnknown` with `ClientSessionHistoryUnavailable`,
  allowing only that warning plus the three reset warnings. The sampler needs
  approximately 180 s of complete samples to reconstruct history. It does not
  distinguish a start from runtime stalls, missed cadence slots, writer lock
  contention, quarantined records, open barriers or durable-write fallback;
  no provenance state is added. No elapsed heartbeat time authorizes this
  exemption. Missing peers, expired-unconfirmed sessions, telemetry Unknown,
  any other Unknown cause and
  any unrelated warning retain the configured mode's ordinary behavior.
  A log ping signals neither success nor failure, clears no existing alert, and
  counts as a send for the interval. In `ok_only` mode it is withheld.
  There is no local 600 s grace or escalation. The monitor alerts on its timeout
  (period plus grace since the last success) if session readiness never recovers;
  daemon restarts and repeated resets that never reach 0 cannot extend that
  deadline. The accepted trade-off is that a persistent runtime history fault,
  including durable-write failure, is paged only by this timeout, not immediately;
  the on-host `client-session-history-alert` event still fires. `ok_only` never
  pages immediately anyway. The timeout bounds the continuous absence of success,
  so short recoveries to 0 can reset it repeatedly. A real serving failure visible
  only as stale handshakes remains exit 0 after reconstruction under the unchanged
  Protected-with-stale policy. Relative to 0.1.3, the reset exemption is narrower:
  reset combined with peer-missing, expired-unconfirmed, telemetry-unavailable or
  history-unavailable warnings now uses ordinary failure reporting, enforcing the
  sole-cause rule. Old grace files are removed along with their writer lock
  best-effort when checks first start;
  cleanup errors are ignored. Start with at least 10 minutes of monitor grace
  for ordinary sleep/wake recovery and tune to measured reset times. The monitor
  grace alone determines this allowance: more grace reduces transient pages but
  delays pages for a dead gateway or a reset that never recovers.
- Truthful (I3): the ping is derived from a verdict at most one interval old;
  a dead or hung scupperd sends nothing because the watchdog-gated
  iteration never completes. Each delivery child gets a deadline (verdict
  start + min(30 s, interval), monotonic) and exits without sending once it
  has passed. This is best-effort bounded sender staleness, not a network
  delivery guarantee: packets already in the network cannot be recalled and
  receiver expiry is required for strict freshness. Sockets use SO_LINGER(0) and TCP_USER_TIMEOUT equal to the
  remaining deadline, refreshed before each socket operation. TCP_USER_TIMEOUT
  does not shorten the first retransmission or tail-loss probe. Before every
  socket write the child reads the current TCP_INFO.tcpi_rto (via the safe
  SOCK_DIAG interface) and requires more than RTO + 1 s remaining, and at least
  2 s. Closing or killing the child discards unacknowledged bytes. The child
  arms its own SIGKILL timer independently of the parent's process-group kill;
  while SIGSTOPped, the socket's kernel timeout still runs. Code 5 is never
  sent (scupperd is the sender). Coverage is the gateway-side verdict
  (§12).
- The URL is a secret ref (it identifies the check). Failures are retried
  once, then `HeartbeatFailed` (warning); the external service's own alert
  is the safety net.

M2 implementation deviations: a separate fresh check thread runs concurrently
with the reconciler (an exception to ADR 0004's single synchronous reconciler;
the thread may durably commit client session confirmations under the separate
session writer lock, but never persists reconciler intent). Verdict time is the
check's start, the oldest observation it can use; checks taking 20 s or longer are
ineligible, including after SIGSTOP/resume. The next check is scheduled from the
last send attempt, so attempts, including failures, are throttled by the interval;
a check rejected for health is also throttled. Retries retain the original
deadline. Stuck checks after 40 s and deliveries 10 s past their deadline emit
`HeartbeatFailed` and release their receiver, permitting another cycle. Before
rebuild or apply, check workers get at most 50 ms to finish. A stuck check
worker is detached and its receiver closed; its late verdict cannot authorize a
send or veto repair. A detached confirmation worker can retain the session lock
while storage is blocked: the sampler skips the busy slot and lifecycle hooks
keep their bounded waits. Deadline, invalidation, opening and incarnation fences
prevent a late confirmation from authorizing a new epoch. Clean stop waits up to
three seconds for the session lock without invalidating on transient contention.
Each detachment emits `HeartbeatCheckDetached`. Completion handles remain tracked
until exit; at most four detached checks may remain live.
While that cap is occupied, no new heartbeat check starts, and each due attempt
emits `HeartbeatSkipped` with reason `HeartbeatWorkerLimit` (at most once per
configured interval). The drain runs before the scheduler charges the boot attempt.
Healthy verdicts rejected as stale emit the informational `HeartbeatSkipped`
event with reason `Stale`, at most once per minute.

Every accepted fresh nonzero check is recorded as `HeartbeatCheckVerdict` with
its code, closed value-free reason, heartbeat action (`Success`, `Log`, `Status`,
`Withheld`), and cumulative per-(code, reason) observation count, including
suppressed observations. A fixed-size table debounces each key independently:
its first observation emits immediately, and subsequent observations emit at most
once per ten minutes, even across intervening reasons and recoveries. Recovery
transitions emit `HeartbeatCheckRecovered`, with code 0, reason `Protected`, the
action and a cumulative recovery-transition count, also at most once per ten
minutes. A suppressed recovery remains pending and emits once, with suppressed
transitions folded into its count, on the first healthy check at or after the
previous recovery event plus ten minutes. A newly logged failure clears that
pending recovery; a later recovery starts a new pending transition. Healthy
checks used only to flush a pending recovery do not increment its count. Other
consecutive zeros emit nothing. Tracking is per daemon process: `DaemonStarted`
is the boundary, and failures spanning a restart do not promise a recovery event
unless observed again after restart. The action describes only the emitting
observation; intervening actions can differ. `Log` decisions record the class
actually attempted, or `Withheld` if nothing was attempted, while `Status` and
`Success` record the class decided even when preparation fails and nothing is
sent. A log-class event waits for the delivery worker to report the first
attempted request class, so the `/log` to `/3` fallback records `Status`, not
`Log`. Preparation failure or timeout before
an attempt records `Withheld`. This wait preserves heartbeat-event order without
holding protection-verdict events. `Withheld` includes alerts-only
checks with no heartbeat configured, delivery already running, and verdicts that
miss their send window. These events go through the same bounded queue and
retention rules as other audit events; they contain no addresses, raw diagnostics
or monitor URL. Existing protection-verdict events continue to drive protection
alerts, including fresh changes observed while a delivery is in flight.

Delivery uses HTTPS GET for success/status pings and POST with
`Content-Type: text/plain; charset=utf-8` for neutral log pings. Child exit codes are 20 (HTTP
non-2xx or malformed response), 21 (deadline/timeout), 22 (internal/protocol),
23 (identity), 24 (other TLS protocol failure), 25 (network transport), 26 (exec),
27 (secret), 28 (TCP_INFO/RTO read failure), 29 (write refused by deadline/RTO
rule), 30 (connection reset) and 31 (certificate/verification failure); 0 is
success. Events and daemon stderr preserve these value-free failure categories.
Status includes `heartbeat_last_success_age`, advanced only by delivered `/0` or
bare healthy-only success pings, never by `/log` or nonzero status pings.
Non-log child requests omit the new `log` flag, preserving the 0.1.2 wire format.
Stored URLs retain the 0.1.2 two-byte suffix reserve; when a request target leaves
insufficient space for `/log`, only that ping falls back to ordinary `/3`.
URL secret files accept exactly
one trailing newline, with no other whitespace trimming. Before reading any
secret stdin bytes, the child disables core dumps, sets NoNewPrivs and becomes
NotDumpable. After parsing the request and rejecting expired jobs, it checks all
real/effective/saved/filesystem IDs through Linux procfs (the safe getresuid/getresgid equivalent available here),
empty supplementary groups, empty inheritable/permitted/effective/ambient
capability sets and NoNewPrivs. Its inherited capability bounding mask can remain
nonzero; NoNewPrivs and the empty live sets prevent regaining those capabilities.

Explicit M2 non-goal: scupper does not restrict the host network namespace.
`scupper-alert` can reach the uplink, loopback and host services like any host
process. Endpoint confinement is a property of the child implementation, not a
host firewall sandbox. The child receives only a root-owned URL and sends no
client data. The lab's dedicated endpoint tuple is not targeted by client flows;
its tuple-only oracle allowance is cross-checked with an established socket
owned by the locally allocated `scupper-alert` uid in L53/L53b.

The absolute CLOCK_MONOTONIC sender deadline bounds staleness best effort,
not network delivery; it assumes parent and child share a time
namespace. It does not advance during system suspend; wall-clock freshness over
suspend remains a documented M2 limitation. Linux kernel transmission deadlines
bound locally queued work; they cannot recall packets already in the network.

Lab deviations: L53 completes a TLS handshake before dropping the encrypted GET,
then kills the parent and proves the child is alive near its deadline and exits
by deadline +1 s. L53b stops that child near its deadline, proves it remains alive
past it, removes the drop, and checks all outbound TCP payload timestamps for
late retransmissions while the child is still stopped. Quiet windows cover at
least three minimum intervals and check both ClientHello counts and parent
launch traces, with healthy cadence controls. The testing build injects code 3
and code 5 to exercise positive status suffix and suppression controls; parent
traces describe launch decisions, while the resolve unit test covers the actual
GET path suffix. Only testing builds accept the disposable local TLS CA and
handshake pause fixture. Whole-run lab deadline is 1900 s (formerly 1600 s), and
the four CI shards allow 30 min (formerly 25 min) including setup slack.

---

## 14. Mac client (ADR 0021, 0030, 0033)

On qualified configurations, the effective pf policy blocks traffic outside the
documented exceptions. Checks target 1 s and 5 s intervals while the helper runs.
Detected failures trigger repair attempts or a NotProtected status. Detection and
recovery have no guaranteed maximum duration; transient changes and states
admitted during them may escape detection. Drift between checks is an accepted
residual: status can remain Protected until detection or proof expiry. On the Mac, protection from the first
packet at boot is not guaranteed: early helper/anchor load is best effort, and
the boot gap is an accepted residual measured in 5a2c native qualification and the
5a4 lab qualification. First-packet protection requires an optional separate default-deny network device in front of the Mac (the user's choice, not the scupper gateway); a Network Extension backend is the roadmap.
The gateway boot requirement is unchanged. pf filters IP traffic through the
network stack; BPF or raw-frame
injection is outside this claim. Bridged VM, vmnet and Internet Sharing paths
require separate qualification before their traffic is covered.

`scupper mac status` states this claim, shows the last full verification time,
and becomes `Unknown` when observations are stale. Gap distributions are measured
and reported, never presented as a bound. A replaced root helper is outside this
claim. IPv6-only underlay networks are unsupported in M5a. IPv6 is routed into
the tunnel (split `/1` routes); it exits only where the gateway has a qualified
v6 exit (M4, V-11) and otherwise fails closed at the gateway. The legacy
app-binding statement below that there is no IPv6 exit predates M4 and must
be read with this qualification; the binding settings remain as documented.
The exceptions below are destination/address/port exceptions, not authentication
of the sending process or remote peer. The UDP endpoint and TCP 22 exceptions
are bounded bypasses: any local app can send bytes to those IP:port pairs
outside WireGuard.

### Components and ownership

This section consolidates the resource-model implementation. It supersedes the
earlier resource-model specification's whole-group ordinary sweep, unchanged
anchor/no emergency loop, emergency refusal without reservation, and
Recovery-creates-files wording; the rules below describe the current engine.

`scupper-mac` owns the Mac integration; anchor rendering, observation parsers,
and the verifier are pure in `scupper-core`. scupper's own code forbids unsafe
code except in the private `sys` module of `scupper-darwin`, which provides a
typed, owned Darwin FFI boundary (amended by ADR [0034](adr/0034-darwin-ffi-boundary.md)).
The pinned `wireguard-go` dependency uses unsafe internally. The helper
uses absolute paths to macOS system tools (`pfctl`, `ifconfig`, `ipconfig`,
`route`, `scutil`, `launchctl`, `sudo`, `osascript`), typed validated inputs
(including rejection of newline injection), bounded output and deadlines.
No shell script runs as root.

The `engine` module serializes requests, core transitions, effects and status.
The pure `scupper-core::mac::lifecycle::Machine` plans ordinary work and owns
reference accounting. `snapshot.rs` encodes its durable state and matching
reference evidence. The `Platform` trait supplies typed storage, process, tool,
network and observation operations. `platform/fake.rs` implements that boundary
with a separate kernel model and injected faults; it answers observable queries,
not ownership or protection oracles. A native macOS adapter is still 5a2c work.
Tool deadlines, checked full synchronization, complete enumeration and lock-file
validation are adapter contracts, not yet qualified macOS behavior.

The root LaunchDaemon `net.scupper.helper` owns pf, the persisted join intent,
the supervised tunnel child, UAPI, addresses, routes, DNS and MTU. Its launchd
job must use `RunAtLoad` and unconditional `KeepAlive = true`, including restart
after successful exit (5a3; see the carried requirements below). It parses no
gateway HTTP/JSON (M6a adds only the fixed-origin release download below), reads no user configuration
and resolves no user secret backends. Its configuration and state live under
`/Library/Application Support/net.scupper/` in root-owned 0700 directories;
private-key files are 0600. The packaging layout places the helper and pinned
`wireguard-go` in `bin/` under that directory (root:wheel, 0755, all parents root-owned and
not group- or world-writable), with recorded sha256 hashes. They run by absolute
path with a fixed minimal environment. The current engine child pin is
`/opt/scupper/wireguard-go`; aligning this with the packaged layout is 5a3 work.

The macOS release includes `wireguard-go` built in CI from a pinned upstream tag
with a pinned Go toolchain; its sha256 is in the release checksums. The helper
starts `wireguard-go -f utun` with a kernel-assigned interface number as its
foreground, supervised child. The engine reserves the child generation durably,
requires a confirmed sweep before spawn, and checks supervised identity before
loading joined policy. The
platform supplies current-generation readiness, UAPI and utun evidence; an
interface name alone is not sufficient (5a2c: to be qualified). It replaces
`wg` and `wg-quick` by configuring the WireGuard UAPI socket (`set=1` key/value
protocol), with bounded framing, deadlines, read-back and no key logging. It
configures `10.99.0.2/32`, `fd00:99::2/128`, the peer's allowed IPs
`0.0.0.0/0, ::/0`, and the numeric IPv4 endpoint fixed at setup, for example
`198.51.100.7:51820`. No LAN DNS bootstrap is allowed.

The root-owned local socket accepts typed requests authenticated with
`LOCAL_PEERCRED` against the enrolled owner's uid only, not whichever user is
currently on the console. In M5a, "enrolled owner" means the uid that ran
`scupper mac setup`, recorded by setup before elevation; setup requires a
non-root invoking user. It does not imply M5b enrolment. Any process running
as this user can request leave;
the CLI asks for confirmation to prevent accidents. A TTY prompt is not an
authorization boundary against another process of that uid. Socket and input
validation must not turn same-user access into arbitrary privileged execution.

The M5a user CLI is `scupper mac setup|join|leave|status|uninstall|selftest`:

| Command | Contract |
|---|---|
| `setup` | User-run installer with one admin prompt, from the release archive verified by the user's own `scupper`; imports the existing `~/.scupper/scupper0.conf` as specified below, records the invoking uid as owner, and installs the helper, pinned child and launchd job. |
| `join` | Persist intent and establish verified enforcement before starting the tunnel; existing connections are reset when you join. |
| `leave` | Confirm the intentional removal of protection; clear intent only through the serialized leave operation. |
| `status` | Show join intent, observed enforcement, tunnel health, last full verification time and durable errors separately; non-zero on failure or stale/unknown enforcement while join is intended. A fresh handshake cannot upgrade enforcement to `Protected`. |
| `uninstall` | Explicitly leave before removing owned files and launchd job; interrupted removal must remain recoverable and must not silently clear join intent. |
| `selftest` | Non-destructive probes with positive controls, reporting exactly what was observed; never remove protection. |

M5a failure reporting is a durable error state, non-zero `status`, and a minimal
desktop notification sent by the helper into the enrolled user's session using
`launchctl asuser <uid> sudo -u <user> /usr/bin/osascript …`, with absolute
paths for launchctl and sudo too. The recorded owner uid determines `<user>`;
`asuser` selects only the bootstrap namespace, and `sudo -u` drops privileges
before the interpreter starts. Use a fixed script with the bounded, validated
message passed as an argument, never interpolated into script source. The
notification child has a deadline; failure or an absent user session never
affects enforcement or clears the durable error. The full user agent, auto-join,
gateway-aware notifications, enrolment and bundle copies belong to M5b.
Unattended provisioning/upgrades belong to M6a (see below).

The authoritative snapshot has two fixed 16 KiB physical copies, A and B. It
contains core `Durable`, two reference-evidence slots, endpoint, owner uid,
previous helper incarnation, an eight-record request replay window and an
optional internal error. It contains no durable child, anchor, DNS, route or
dispatch records. Collection and reason bounds are checked during decoding;
checksums cover the header and body, and canonical encoding and zero padding are
validated. Sequence, reference, generation and request counters must be below
`2^62`. An unrepresentable state, encoding failure or exhausted commit sequence
enters Stuck; bounds never authorize dropping reference evidence.

A commit writes the same bytes to A, then B, and completes only after both
checked file syncs succeed. Ordinary intent, generation and acquisition
reservations must commit before dependent effects. Numeric release additionally
commits its evidence pre-mark. Re-observable work may continue while completion
persistence lags. Unchanged snapshots are not written: plain observations and
successful maintenance flushes update volatile evidence. Retrying blocked storage
rewrites both copies even if the in-memory snapshot compares equal. Fixed size
bounds logical storage, not APFS copy-on-write space requirements.

Startup classifies each copy as valid (`V`), checksum-valid but semantically
invalid (`I`), unknown format (`X`), torn (`T`), missing (`M`) or unreadable (`U`).
Unreadable copies get three attempts, normally five seconds each, with 100 ms
pauses. The A-first protocol makes classification asymmetric:

| A | B | Selection and storage action |
|---|---|---|
| V(g) | V(g), identical bytes | Trust A. |
| V(g) | V or I with lower sequence; T, M, U or X | Trust A; repair B from A. |
| T, M or U | V(g) | Trust B; repair A from B. |
| Any other pair | Any | Recovery write. This includes newer B, equal-sequence disagreement, and I or X in A. |

Pair repair exclusively creates a missing mate, with preallocation and checked
file and directory syncs; otherwise it rewrites the mate. Recovery replaces the
pair with a held join intent and two uncertain acquisition entries. It retains
the best checksum-valid helper identity, preferring valid snapshots, and uses
install owner/endpoint and the current known boot when available. Its sequence
is one above the greatest checksum-valid sequence, or one if none is usable or
the next value would exhaust the counter. Torn and unknown-format headers confer
no sequence authority. Unknown-format bytes may be overwritten by Recovery.

Ordinary startup takes the instance lock, probes both copies read-only within a
shared one-second budget, reads the install record, classifies the full copies,
checks launchd/process-group ownership, creates the control socket, repairs or
writes Recovery, closes the start fence, and commits the new helper incarnation
before ordinary D-class work. Uncertain probe intent can trigger stateless Lockdown before these gates.
Install reads have a five-second total budget; an unavailable record stays
unavailable for this process. Failed repair/commit enters PersistBlocked after
startup can proceed; native fence closure still permits N-class safety work.

Recovery writes never create a file. If either copy is missing and no valid
copy exists, the helper stays PersistBlocked until setup re-establishes the pair.
Only both missing copies set the enforcement reason `storage missing: reinstall`;
other such pairs report `storage failing`. Recovery holds, so text instead reads
`state untrusted: run leave` (or `containment attempted; safety unproven`); the
reinstall instruction is only in the enforcement field. Leave can clean up after
startup gates close, but cannot commit durable success. Only pair repair creates
a missing mate. There is no fresh-install inference or Recovery path that creates
both files; setup must establish the pair safely.

| Resource | Ownership and removal |
|---|---|
| pf references | Core entries plus evidence; settle only by the reference protocol below. |
| Anchor | Fixed `com.apple/scupper`; Leave removes its configuration; the empty anchor name may remain until reboot. After emergency writers are drained, a complete configuration-absence read skips all flushes; otherwise scoped rules, nat, Tables and dummynet flushes are followed by a complete configuration-absence read. Absence does not establish absence of runtime states or src nodes. Qualification uses unhooked `scupper-qual/scupper`, which supplies no reachability, ordering or blocking evidence. |
| pf states | Global `pfctl -F states` is an ownership exception: it destroys foreign states; no restore can return them. Success requires checked complete/reaped output with a numeric count, never an asserted count or live read-back. Native selective interface removal is unqualified: nonempty calls fail without mutation and trigger policy reload plus global flush before fresh Protected publication. |
| DNS | Fixed `State:/Network/Service/com.scupper.tunnel/DNS`; remove and read back absence. |
| Tunnel processes | Pinned path, executable vnode identity (including hard links), or exact in-memory pid/start records; recheck start time before signalling. Sweep confirms absence with complete enumeration. Recheck and kill are not atomic: PID reuse between them is an accepted residual, except for own unreaped children. |
| Routes | Remove the configured endpoint's static host route; split routes disappear with the owned tunnel and are checked independently. A pre-existing host route to the endpoint is treated as ours and is not restored; routes to unrelated destinations are preserved. |
| Artifacts | Remove managed generation name files, child sockets and partial/temporary files; retain the lifetime lock and control socket. Require a complete empty managed inventory before Left; unknown entries prove no absence. No durable per-artifact inventory. |

The start fence covers eligible members of the previous helper group and older
launchd-orphaned pinned tools and tunnel processes. It excludes self, checks for
pgid reuse and known boot changes, and requires a second complete enumeration.
With no recoverable previous helper, an older unowned orphan with an unreadable
path or tunnel binary name can withhold closure without establishing ownership.
Ordinary sweeps kill owned processes individually, preserving unrelated group
peers. Unknown ownership or incomplete enumeration names survivors and prevents
spawn and Left publication. The start fence kills launchd-orphaned (`ppid 1`)
pinned tools older than this helper, whatever their owner; a foreign launchd job
running a pinned tool directly can therefore be killed (accepted residual).
With unknown boot identity, a reused previous group whose leader has exited can
also be killed. Attribution is a qualification assumption, not proof.

### pf policy and DHCP/ND lifecycle

The helper owns only `com.apple/scupper`, reached through the stock
`anchor "com.apple/*"`. It never edits `/etc/pf.conf` or rebuilds the main
ruleset. Ordinary enablement uses `pfctl -E`; numeric release uses
`pfctl -X <token>`, never global `pfctl -d`.

The reference protocol replaces resource history. At every ordinary commit the
evidence keys must exactly match the core's token and acquisition entries, in
canonical order. A mismatch enters Stuck. At most two entries fit the snapshot;
an ambiguous acquisition occupies its slot until evidence settles it.

| Operation | Durable reservation | Outcome |
|---|---|---|
| Acquire | Core `Acquire(sequence)` plus known boot evidence, committed before `-E` | A nonzero token and one complete reference read matching its token/pfctl pid yield `ReferenceAcquiredFor` and a pid/timestamp fingerprint. Without that read the acquisition remains uncertain. Definite `NotStarted` is failed then settled Void only with freeing fences closed; otherwise it remains uncertain. Other failures remain uncertain. |
| Release | Set `release_unknown = true` and commit before `-X` | Confirmed success settles Released; the adapter's qualified invalid-token result settles Absent. Every other outcome retains the token and pre-mark. |

Apart from confirmed release, a definite never-started acquisition (settled only
with freeing fences closed), and a reservation whose effect was never dispatched,
entries are freed only by this evidence:

1. Two known boot-session ids differ. Unknown on either side proves nothing;
   a boot timestamp is never substituted for `kern.bootsessionuuid`.
2. A complete post-fence reference enumeration lacks the token. Absence frees a
   numeric token even with `release_unknown`; it cannot free an unknown acquisition.
3. A complete post-fence pf-info read reports Disabled, **and** the per-release
   qualification enables the pf-disable invalidation assumption ([X]): disabling
   pf invalidates all references. This switch defaults off. Only this qualified
   rule frees every entry.

A complete read requires successful exit, bounded untruncated output and every
line parsed. Reference enumeration must also prove completeness at the ioctl
boundary: XNU can silently truncate and omit the oldest tokens; parsed text and
exit zero alone are insufficient. Reconciliation requires committed helper
identity, closed startup and tool fences, and no unconfirmed sweep before taking
freeing reads. Independent emergency accounting may settle absent tokens from a
complete enumeration with start/tool fences closed; it does not require the
helper commit or the no-unconfirmed-sweep gate. Startup also settles known boot
changes before constructing the restart plan.

Numeric release requires a held token, no `release_unknown`, two known equal
boot ids, and presence in the complete post-fence enumeration. When fingerprints
are qualified, pid and timestamp must match too. While join is intended, retain
the current token, or the first predecessor if no current token exists. Foreign
references are never released. Without qualified fingerprints, same-boot external
release and token-number reuse remains a residual ownership risk.

Settlements reach the core as typed `ReferenceSettled` events before committing.
Each changes acquisition revision; an active acquisition is first completed or
failed before settlement. Reconciliation captures its summary context
**after** the final settlement, then schedules fresh verification. Incomplete
reads and uncertain acquisitions cannot become an authoritative summary. Reference
errors remain separate from enforcement errors and never gate connectivity
cleanup. A token marked `release_unknown` is never numerically released again;
token absence cannot free an `Acquire` entry. Two retained entries can prevent
ordinary counted acquisition until valid freeing evidence arrives. New ordinary
and emergency counted acquisitions require a known current boot, checked before
reservation and again before effect; later reads never fill unknown provenance.
Recovery entries recorded with unknown boot can remain unresolved across every
later known boot and reboot until qualified [X] freeing or safe setup reset.
The anonymous enable fallback below attempts to restore filtering without
settling entries or granting Join or protection.

These rendered examples select physical interface `en0`, endpoint
`198.51.100.7:51820`, lease server `192.0.2.1`, and current-generation tunnel
`utun6`. Interface names and addresses come from validated observations.
Endpoint UDP and TCP 22 passes and the ND matrix apply only to the selected
physical interface. DHCP is tracked separately on **every physical interface**, where "physical
interface" means an interface that backs an enabled network service with DHCP
configuration in the SystemConfiguration store (typically Wi-Fi and Ethernet
`en*`); `awdl*`, `llw*`, `ap*`, `bridge*`, `anpi*` and any interface type not
qualified in V-21 get no DHCP pass. The set is recorded in V-21 per OS build. Tracking
includes an interface with no lease or gateway yet: all physical interfaces
get the acquiring/rebinding rules initially, then each switches to bound rules
when it has a validated lease. Newly discovered physical interfaces get acquiring
rules before path selection; an inactive link's rules permit acquisition when it
comes up. Non-selected physical interfaces receive only their DHCP passes.
Each pass states either `keep state (if-bound)` or `no state`; the final rule
blocks everything else. Multi-uplink path-selection details remain **to be fixed
in 5a2**; multiple leases alone are not an ambiguity or a verification failure.

Pre-tunnel, **bound DHCP phase**:

```pf
pass quick on lo0 all no state
pass out quick on en0 inet proto udp from any to 198.51.100.7 port 51820 keep state (if-bound)
pass out quick on en0 inet proto tcp from any to 198.51.100.7 port 22 keep state (if-bound)
# Bound: renew only to/from the current lease server.
pass out quick on en0 inet proto udp from any port 68 to 192.0.2.1 port 67 no state
pass in quick on en0 inet proto udp from 192.0.2.1 port 67 to any port 68 no state
# ND: RS out, RA in, NS/NA both ways; DAD only to solicited-node multicast.
pass out quick on en0 inet6 proto ipv6-icmp from fe80::/10 to ff02::2 icmp6-type 133 no state
pass in quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1 } icmp6-type 134 no state
pass out quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1:ff00:0/104 } icmp6-type 135 no state
pass in quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1:ff00:0/104 } icmp6-type 135 no state
pass out quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1 } icmp6-type 136 no state
pass in quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1 } icmp6-type 136 no state
pass out quick on en0 inet6 proto ipv6-icmp from :: to ff02::1:ff00:0/104 icmp6-type 135 no state
pass in quick on en0 inet6 proto ipv6-icmp from :: to ff02::1:ff00:0/104 icmp6-type 135 no state
block drop quick all
```

Joined, **bound DHCP phase** (the only additional passes are for the owned utun):

```pf
pass quick on lo0 all no state
pass out quick on utun6 all keep state (if-bound)
pass in quick on utun6 all keep state (if-bound)
pass out quick on en0 inet proto udp from any to 198.51.100.7 port 51820 keep state (if-bound)
pass out quick on en0 inet proto tcp from any to 198.51.100.7 port 22 keep state (if-bound)
pass out quick on en0 inet proto udp from any port 68 to 192.0.2.1 port 67 no state
pass in quick on en0 inet proto udp from 192.0.2.1 port 67 to any port 68 no state
pass out quick on en0 inet6 proto ipv6-icmp from fe80::/10 to ff02::2 icmp6-type 133 no state
pass in quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1 } icmp6-type 134 no state
pass out quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1:ff00:0/104 } icmp6-type 135 no state
pass in quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1:ff00:0/104 } icmp6-type 135 no state
pass out quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1 } icmp6-type 136 no state
pass in quick on en0 inet6 proto ipv6-icmp from fe80::/10 to { fe80::/10, ff02::1 } icmp6-type 136 no state
pass out quick on en0 inet6 proto ipv6-icmp from :: to ff02::1:ff00:0/104 icmp6-type 135 no state
pass in quick on en0 inet6 proto ipv6-icmp from :: to ff02::1:ff00:0/104 icmp6-type 135 no state
block drop quick all
```

In **acquiring/rebinding**, replace the two bound DHCP lines for each physical
interface in either form with exactly these lines (substitute its name for
`en0`, and render a pair for every physical interface still acquiring):

```pf
pass out quick on en0 inet proto udp from any port 68 to 255.255.255.255 port 67 no state
pass in quick on en0 inet proto udp from any port 67 to any port 68 no state
```

Initial acquisition and network change enter acquiring on each affected
physical interface, independently of which uplink carries the endpoint. The
helper observes the lease server and lease/T1/T2 information through bounded
`ipconfig getpacket <if>` reads; an expected no-lease response or an expired
lease remains acquiring. Malformed/unparseable output is a verification failure,
not a validated lease. The exact parsing and timer derivation are to be fixed
in 5a2. A validated lease
selects bound mode for that interface; renewal before T2 goes only to that lease
server. At T2, re-enable its acquiring/rebinding rules until a lease is bound
again. Re-render, load and capture a normalized read-back baseline as specified
below when an interface, phase or lease server changes. For a DHCP phase/server
change or DHCP-interface-set change, no-teardown replacement is allowed only
with unchanged transport identity: selected uplink, its local address and gateway,
numeric endpoint, endpoint route and supervised tunnel generation. Stateful
permissions must also be unchanged. First verify the live own anchor (both its
separate read and tree read) against the current-generation baseline and check
joined child identity; simultaneous drift takes the full pre-tunnel, all-state
flush and rejoin path. Under the serialized lifecycle, replace the complete
current-form anchor, read it back, semantically validate it and establish a new
policy-generation baseline, then recheck transport and full enforcement. Keep
the child and admitted states only while those invariants hold. DHCP rules use
`no state`; remove states bound to vanished interfaces and verify their absence
before completing replacement. Any other transport or stateful-permission change
takes the full rejoin. A gap always requires a checked all-state flush before
protection returns, including during replacement. Failed replacement/read-back
invalidates protection; do not assume the old policy remained intact. Replacement
atomicity and failed-load behavior require per-build qualification.
The broad inbound source in acquiring/rebinding is intentional: this is an address/port exception, not
a claim that DHCP packets or processes are authenticated (V-21).

The ND matrix applies in both DHCP phases and both anchor forms:

| Message | Direction on selected physical interface | Source | Destination |
|---|---|---|---|
| RS (133) | out | `fe80::/10` | `ff02::2` |
| RA (134) | in | `fe80::/10` | link-local unicast or `ff02::1` |
| NS (135) | in/out | `fe80::/10` | link-local unicast or solicited-node multicast `ff02::1:ff00:0/104` |
| NA (136) | in/out | `fe80::/10` | link-local unicast or `ff02::1` |
| DAD NS (135) | in/out | `::` | solicited-node multicast only |

Hop-limit handling (255) is **decided per OS in qualification**; the qualified
OS record must specify the enforcement mechanism or limitation. The examples
above do not assume a portable pf hop-limit syntax. No DHCPv6 or other IPv6
traffic passes on the underlay. Next to the numeric UDP endpoint exception,
there is exactly one SSH destination exception: outbound TCP 22 from the Mac
to the gateway endpoint IP only, on the selected physical interface with
`keep state (if-bound)`. The CLI pins the SSH host key. Both are bounded bypasses:
any local app can send bytes to that IP:port outside WireGuard; UDP is not proof
of WireGuard, and the TCP exception does not authenticate an application.

ADR 0008 stands unchanged: SSH reaches the public, host-only listener, never
the tunnel. In M5a the exception keeps all gateway CLI operations available
through §10's SSH transport without leave, including deploy/rollback (ADR 0026)
and high-risk local-socket mutations via SSH (ADR 0029). M5b moves routine admin
to the tunnel API and turns public SSH into an explicit, expiring break-glass
switch. High-risk mutations, deploy/rollback and API-unavailable fallback still
use SSH and require that switch to be open; API authentication failures never
trigger fallback. Closing or expiry removes the TCP 22 pass **and its admitted
states**, with checked state removal and read-back through the serialized state
machine. Switch authorization, expiry persistence and restart handling must be
specified and qualified in M5b; an uncertain expiry must not reopen SSH. A
closed-by-default switch conflicts with ADR 0008 (break-glass independent of
every scupper component) and §10's SSH fallback, so M5b must amend ADR 0008 and
§10 first, including recovery when the helper is hung and can neither open the
switch nor leave.
LAN access and captive-portal bypass are unavailable in M5a. LAN DNS, DoT and
mDNS are blocked by the final block; DNS configuration is functionality, not
the kill switch.

### Verifier contract and status

The verifier accepts only a small qualified surrounding configuration: the
stock macOS main ruleset and stock anchors observed on the qualified OS matrix.
Stock names alone confer no trust: every live anchor other than our own must
match its qualified normalized contents exactly, including unreachable anchors
and siblings after ours. Our anchor matches its intended-generation baseline,
never a stock record. Before our all-traffic quick decision, stock filter rules
must not match governed traffic (including traffic our anchor would block).
Any preceding quick pass produces `NotProtected`.

Inventory and invocation are separate evidence. Collect recursive live
`pfctl -vv -s Anchors` output before and after collection, plus filter and
translation reads for every enumerated anchor, including structural parents,
nested anchors and translation-only anchors. This exact recursive command and
its full-path, two-space-indented output are synthetic until per-build
qualification, including top-level names beginning with `_` (hidden without
`-vv`), nested and unreachable paths. Incomplete recursion fails closed.
Require identical inventories, exact equality between enumerated paths and completed reads, explicit recursive
completion evidence and bounded depth, output, traversal work and command time.
Derive execution paths from hook predicates, relative references, wildcard
expansion and strcmp order. The supported subset is unconditional, non-quick
filter hooks with resolvable downward relative references. Reject conditional,
quick, absolute/parent, cyclic or other unsupported references and incomplete
traversal. Storage paths or a copied qualification inventory cannot establish
reachability. Only an exact qualified scrub hook is acceptable. Its children may
contain filter-only rules when their exact contents belong to the qualified stock set;
unknown/changed scrub-hook children are refused explicitly. Actual scrub
statements in non-own anchors remain unsupported.
Later filter decisions cannot override our unconditional quick decision, but
this argument does not apply to translation.

Observe top-level `pfctl -s nat` and `pfctl -a <anchor> -s nat` separately from
`-sr`, for the entire live tree. Any translation rule (`nat`, `rdr`, `binat`,
with or without `pass`, or unknown translation syntax) yields
`NotProtected("pf translation present")`. Relevance is **all governed traffic**,
not only DHCP-eligible interfaces. An exception requires exact qualified stock
text and a written noninterference argument; that exception set is **empty until
qualification**. Unconditional qualified translation hook lines are references,
not translation-rule exceptions; resolve their targets from the live inventory.
Dummynet coverage is an open qualification precondition: 5a1 does not observe
its separate `pfctl -s dummynet` ruleset at the root or per anchor. Filter/nat
observations cannot establish its absence. Before qualification can authorize
support, add and qualify that coverage and its reinjection behavior, or establish
an independently qualified exclusion for the build. Qualification must demonstrate
that the collected observations cover every translation/reinjection mechanism
available on the build.

Observations include bounded parses of `pfctl -s info` (reference ownership is
recorded separately, never inferred from info), the main filter ruleset,
recursive anchor inventories, per-anchor filter and nat rules, top-level nat,
`pfctl -s Interfaces -v`, `ifconfig -l`, `scutil --dns`, `route -n get`,
bounded `ipconfig getpacket <if>` lease/server/T1/T2 observations on every
physical interface, and supervised child-generation and UAPI evidence.
Enumerate all interfaces, including virtual interfaces, and reject skip on every
non-loopback interface. Fixtures remain synthetic until captured and qualified
on the supported builds. An unparseable observation
is a verification failure, never evidence of protection. Re-enumeration detects
some races; successful non-atomic reads cannot exclude all transient privileged
changes between reads.

"Exact anchor" means equality with **normalized pfctl output**, not the renderer's
source text. For each intended policy generation: render, load, read back once
with `pfctl -a com.apple/scupper -sr`, semantically verify the read-back against
the intended policy and qualified OS normalization, then store that normalized
text and its hash as the expected baseline. Later reads compare against that
stored text/hash; never refresh the baseline from an unexplained live change.
Lists may expand, ICMPv6 types may print as names and implicit TCP flags may
appear. Qualification records these transformations and reviewed goldens per
OS build; load/read-back or semantic mismatch is a verification failure. A
planned policy change repeats the sequence under the serialized state machine.
Non-atomic capture/read-back cannot exclude a transient foreign mutation.

| Observed state | Result and action |
|---|---|
| Fresh, complete qualified observations; pf enabled, required hook and exact anchor present, no bypass, expected tunnel generation (if joined) | `Protected` for the verified pre-tunnel or joined policy; report tunnel health separately. With join intent, pre-tunnel protection means "joining/recovering", never a finished join. Retain the durable failure and retry count until `Protected(Joined)`; any accepted proof clears the enforcement error; reference errors settle independently. |
| Anchor missing/different | `Repair(load+verify pre-tunnel, kill all states, full verify, rejoin)`; every step must succeed before advancing. |
| pf disabled | Reserve before counted `pfctl -E`, then load/read back pre-tunnel policy, flush states, fully verify and rejoin. When reservation is unavailable, attempt Lockdown preparation then plain `pfctl -e` as described below; retain NotProtected until full verification. Disabled-pf freeing requires the qualified rule above. |
| Required main-ruleset hook missing | `NotProtected("Required pf hook missing; responsible process unknown")`; nothing of ours is evaluated: scupper's policy is not evaluated, and only routing still prefers the tunnel. Treat this as unprotected; persist error and notify. Never rebuild another owner's main ruleset. |
| Earlier quick pass or sibling quick pass that could match our traffic, or skip flag on any non-loopback interface | `NotProtected(reason)`; for bypassed traffic, nothing of ours is evaluated; only routing still prefers the tunnel. Treat this as unprotected; report and notify; do not edit someone else's rules. |
| Unqualified OS/surrounding configuration or unsupported construct | `NotProtected("unsupported pf configuration: …")`; no automatic rejoin through an unverified path. |
| Parse failure, failed/hung privileged step or failed read-back | `NotProtected(reason)`; retain intent, record failure and notify. Credit blocking only where independently verified; if a hook/pass/skip bypasses us, nothing of ours is evaluated for that traffic. |
| Child death, helper restart, wrong/reused utun, or previous-generation name-file/socket | `Repair(load+verify pre-tunnel, kill all states, full verify, recreate child)`; never adopt a surviving interface. |
| Endpoint route recursion, missing physical gateway, or no unambiguous selected path among simultaneous uplinks (multiple leases alone are allowed) | `NotProtected(reason)` until a supported physical path is selected; retain pre-tunnel policy. |
| Tool hash/owner mismatch with persisted join intent | Load and verify pre-tunnel policy and kill states before tool checks; then refuse join with `NotProtected(reason)`; a failed policy load is also reported. |
| Planned DHCP phase/server/interface-set change, exact current anchor and child identity, unchanged transport identity and stateful permissions | Serialized current-form replacement, semantic read-back and full recheck; remove and verify states on vanished interfaces. Retain child and other admitted states only while cleanliness remains valid; after any gap flush all states first. |
| Any translation rule or unknown translation syntax; incomplete live traversal or unknown/changed stock | `NotProtected`; no translation-rule exception is qualified. |
| Observations stale, including helper unavailable/suspended | `Unknown`; show last full verification time, request fresh observations, never reuse a persisted `Protected` result. |

Cheap checks target 1 s (normalized read-back hash against the stored baseline,
pf enabled, hook present); a full walk targets 5 s. `route -n monitor` events
and wake notifications also trigger
checks through serialized monitor events; the native event sources remain 5a2c
work. Default `max_age` is 15 sleep-counting seconds, command deadline 5 seconds,
and maintenance state-flush cadence 10 seconds. These are provisional platform
inputs; neither target interval is a maximum detection or recovery time.

Schedule verification rounds well inside `max_age`,
allowing time for collection and publication before the previous proof expires.
A late round forces a full state flush, dropping admitted connections even if
the policy is unchanged.

Known failures remain errors; staleness cannot turn them into success. Durable
errors belong to lifecycle status, not verifier inputs that would deadlock
recovery. Status keeps persisted join intent, observed enforcement and tunnel
health separate; a handshake never verifies enforcement.

Only the full verifier (`verify` or `verify_lockdown`) constructs a `Protected`
proof. Bind it to the intended
policy generation and normalized baseline hash, supervised child generation,
lifecycle revision, acquisition revision and state-cleanliness epoch. Invalidate these identities on
leave, repair, replacement, child transitions, failures and evidence gaps; discard
results from an earlier identity, including across restart. `verified_at` is the
oldest **start** time of every required observation, derived from individually
recorded read starts; `completed_at` is separate. Use an injected monotonic clock
whose elapsed time includes suspension (or explicitly invalidate on wake).
Expire proofs at the status consumer even if the helper's loop stops; the
proof is valid through its inclusive expiry and stale afterward. Cheap
checks cannot refresh full-walk timestamps; persisted success is historical only.
After a `NotProtected`/`Unknown` period or missed full-verification window,
require a checked state-flush-done observation or qualified exhaustive state
validation for the current epoch before publishing `Protected` again. A bypass
merely disappearing does not remove states it admitted. DHCP replacement may
preserve a still-valid cleanliness invariant, but cannot restore one after a gap.
Keep the last accepted expiry and gap marker independently of the current proof
and status, including across rerender invalidation. The serialized lifecycle uses
the same injected sleep-counting clock to detect missed windows and schedules an
explicit `FlushStates` effect followed by full verification of the joined form
on wake, `NotProtected`/`Unknown`, or an old-cleanliness proof when a joined
policy, validated joined baseline and supervised child remain installed. With
join intent and no pending leave, an idle machine whose installed form is not
Joined, whose child is absent, or whose joined baseline is not validated instead
starts full Recover: pre-tunnel load/read-back, state flush,
pre-tunnel verification, owned child cleanup and rejoin. This also resumes an
aborted Join/Recover after an in-flight effect settles, a failed step, or a
refused expired proof; it needs no new user event. `StatesClean` is
that pending effect's typed completion, bound to its epoch and completion time;
ordinary exit-status completion and unsolicited cleanliness events are refused.
Publish protection only when the proof carries that checked completion and it
is no earlier than the latest gap start or prior expiry. In-flight effects settle
before the new flush plan; leave still wins at every boundary.

### Serialized join, leave and repair

One engine queue carries requests, monitor events, timers and completions. The
default capacity is 64. Overflow discards coalescible observations, invalidates
proofs and reports backpressure without dropping caller-owned requests or effect
results; the caller retains refused input. Dispatch ids are volatile and stale
completions never reach the core. A rejected matching completion becomes Failed;
if that fallback is rejected, enter Stuck rather than restarting the reducer.

Request ids are nonzero and below `2^62`. The snapshot retains eight replay
records, including completion and Join cancellation states. Join admission
reserves a slot for Leave, allowing at most seven unsettled/queued Joins. Settled
records are evicted oldest first. Leave can evict pending replay history rather
than refuse connectivity cleanup, and records queued Joins as cancelled. An id
retried after eviction can act again. An unfinished admitted Join is replayed on
restart when desired Left and no internal error prevents it. Join waits behind
an idle reconciliation until its summary finishes; Leave preempts it.

| Mode or durable state | Behavior |
|---|---|
| Starting | Leave requests are queued until ownership, the control socket and the start fence are established; Join is refused until Normal admission. Resolve startup storage and commit this helper. Stateless containment can precede these gates. |
| Normal | Run the core plan, with checked effects and current-context observations. |
| Recovery hold | Durable `hold`, not a separate dispatch mode. Run the blocking prefix and owned cleanup, with no CheckTools/rejoin/spawn suffix. Refuse Join until Leave clears hold. Readable install uses installed pre-tunnel policy; unreadable install uses input-free Lockdown. |
| PersistBlocked | Retry commits; D-class dependent work waits, N-class safety and Leave continue after Starting. Mask Protected and Join success. No ordinary counted acquisition without a committed reservation; use anonymous enable when needed. Never StartChild without its committed generation and a confirmed sweep. |
| Stuck | Freeze the core reducer and retain matching queued acquisition results. Independent emergency accounting may reserve, record or settle its entries by complete post-fence token absence; Stuck Leave commits the union. Reap and observe; maintain fresh blocking or run independent Lockdown when join is intended. Only Leave can initiate cleanup. No in-process restart-resync. |

A persisted internal error restarts under hold when Joined or Leaving was
committed; a Left snapshot stays Left and retains the error until explicit
Leave. A failed launchd-parent/process-group invariant exits without shared-state
writes or Leave authority. Probe containment may already have loaded; status
reports that it is not maintained. Correct ownership and restart to remove
probe-only containment once trusted Left is established. While misconfigured, an
administrator may remove only the fixed helper anchor with
`pfctl -a com.apple/scupper -F all`; pf remains enabled.

1. **Join:** commit intent, reserve/acquire any needed reference, load and
   semantically read back pre-tunnel policy, flush all states and fully verify.
   Check installed tools only after enforcement. Reserve the next child
   generation durably and confirm a process sweep before spawning. Configure
   UAPI, addresses, MTU, endpoint/split routes and DNS with read-backs; verify
   identity, load/read back joined policy and fully verify. Enforcement and
   tunnel health remain separate; a handshake never creates Protected.
2. **Repair:** restore pre-tunnel policy, read back, flush and verify before
   cleanup and recreation. Reconcile references where necessary; qualification
   or hook failure never authorizes rebuilding the main ruleset. A planned DHCP
   replacement can retain the child and valid state cleanliness. After a gap,
   unchanged policy still needs a checked flush and fresh full verification.
3. **Leave acceptance:** in every mode after Starting, preempt queued Joins,
   revoke containment and invalidate both protection caches before cancellation,
   replay bookkeeping or storage waits. Only a newly admitted Join rearms
   containment. Cancel waits and rejoin/repair; feed Leave
   at the serialized boundary and settle an actual in-flight effect with its
   dispatch identity. If merging emergency accounting must wait for that effect,
   retain the accepted request and revocation and retry feeding Leave. While
   Starting persists, Leave is queued; with a structurally unavailable instance
   lock there is no socket and requests are refused. Leave cannot run in those
   cases; the administrator escape is the fixed-anchor flush above. It does not
   persist Leave and continuing containment can reload the anchor. PersistLeaving
   records the authorized cleanup. If its commit fails, advance in memory and
   retry durability while cleanup proceeds. A crash can resume the previous
   committed desired mode; no durable Leave acknowledgement has been given.
4. **Leave cleanup:** sweep/stop the child, clean routes, DNS and artifacts,
   then remove the anchor. Attempt later steps despite earlier failures. There
   is no pre-tunnel prefix, state flush or reference-release step. Leave does
   not wait for reference settlement, capacity, qualification, storage success
   or a verified block to start cleanup after the admission and in-flight
   accounting gates above. Tool fences can still prevent safe anchor removal and
   final verification.
5. **ClearIntent and publication:** independently read back an absent/empty
   anchor, absent DNS key, complete owned-process absence, a complete empty
   managed-artifact inventory, no owned split route and no endpoint host route.
   Check startup/tool fence closure before and after reads; establish process
   absence before accepting artifacts. Recreated artifacts trigger removal and
   a fresh verification attempt. Failures name the remaining item and retry.
   An undeletable artifact or unknown managed entry can indefinitely block Left
   and re-Join; status stays `leaving: artifacts`. A terminal operator workflow
   remains 5a3 work. If the endpoint is unknown, publish the distinct text
   `left (endpoint route not checked)` and `endpoint_unknown` status field,
   never plain `left`; only a later process with readable install data can
   remove that caveat.
   Successful verification clears intent and hold; failed persistence reports
   `left (not durable)` and keeps retrying. Reference entries survive into Left;
   idle reconciliation only releases/frees permitted entries and never acquires.
   Left covers this helper's restrictions and routing, not other products' rules;
   pf may remain enabled. Uninstall requires all these checks, the instance lock
   and confirmed child absence; report remaining pf accounting before deleting
   storage, as specified in the carried requirements.

The mutation fence records unreaped tools by pid and family. Tool deadlines
include cancellation and reap (at most two seconds for reap within the remaining
budget). An open fence blocks other ordinary mutations in that family, all
freeing evidence and Left publication. Leave's cleanup may proceed through the
family gate, but anchor removal drains emergency writers and checks quiescence.
Closing the UAPI socket cancels in-process writes; the subsequent child sweep
removes their target. Storage has an independent single-writer fence: a timed-out
write remains outstanding and no new write starts until it returns. Late writes
can leave a conservative reservation whose ordinary effect was not exposed.
The late-write superset property assumes a single helper writer ([W]), this
storage fence and reserve-before-effect. Whole snapshots are not monotone: a
late write can restore an earlier, more restrictive intent, including Joined
after nondurable Leave. An unreapable kernel operation violates the
tool-termination assumption; status names it and no packet-level recovery bound
follows.

There is a narrow containment exception to the ordinary fence: pinned,
fixed-argument Lockdown loads, token-free `pfctl -e`, verification and
state-only flushes may run before quiescence. No anchor/rule flush, `-E`, numeric
release or tunnel spawn shares that exception. Lock contention exits without
further calls. Structural lock failure instead probes intent read-only, uses
stateless containment and retries the lock every 1–5 seconds; it creates no
socket, counted reference or snapshot and does no general sweep. Leave is
unavailable in this lockless fallback; the fixed-anchor flush above is the
administrator escape. Guarded cancellation can target only exact own tool
children. After acquiring the lock, drain those
tools and resume full startup. The lock lives outside removable state and is
held until process exit; the native filesystem/fd rules remain adapter contracts.

Independent emergency containment does not require a healthy reducer. When join
is intended, pf is observed disabled (or no confirmed helper enable reference is
held), and a counted `-E` cannot be reserved because storage is failing, both
slots are occupied or current boot identity is unknown, the helper runs plain
`pfctl -e` after best-effort Lockdown preparation. When disabled, preparation
attempts load/read-back, invocation verification and state flushing in the same
step; failure never gates enablement. Only trusted pfctl, tool capacity and
containment authority gate the command. Failed anonymous enable retries every
second independently of flush backoff while no ordinary pre-tunnel load is pending; a
pending load blocked by an unreaped own pfctl also defers it (see the tool-termination
assumption). This cadence is not a leakage bound.
Already-enabled pf skips pre-enable preparation. A healthy fenced known-boot
helper reserves a counted reference when ownership is missing instead of taking
an anonymous reference. Full policy, invocation, state-cleanliness, freshness
and fence verification remain necessary for protection; neither enablement nor
attempted containment is a proof. Hold, PersistBlocked and Stuck remain masked.

The token-free `-e` takes pf's single anonymous enable reference. Token release
cannot remove it; pf stays enabled until reboot or a foreign `pfctl -d`, also
after Left. It does not accumulate, and the helper never runs global disable.
The platform contract maps DIOCSTART success and EEXIST to Started and
AlreadyRunning (native mapping qualified in 5a2c); both confirm anonymous enablement, independently of protection verification.
A foreign disable/enable pair entirely between polls can leave this confirmation
stale; a later foreign last-token release can disable pf until the next check.
The platform does not yet expose pf's enabled-since identity. This is an accepted
drift-between-checks residual.

With closed fences and known boot, the independent emergency path first attempts
a committed reference reservation. Under failing persistence in Stuck it permits **one
unreserved counted acquisition per incarnation** (PersistBlocked uses only the
anonymous enable), consumed before exposure and
restored only for definite NotStarted. Otherwise it uses token-free `-e`, also
at the accounting cap or with incomplete pf-info. Lost unreserved `-E` tokens
can accumulate across crashes, at most one per incarnation until reboot; the
ordinary two-entry snapshot is not a cross-incarnation bound. Anonymous enable
neither consumes a slot nor settles existing accounting. Enablement may activate
other products' rules. Stateless commands can race stale writers and are
reasserted on the one-second cadence; no blocking claim is made until the start
fence closes over earlier writers and own tools are reaped. The interval is not
a leakage bound. An identical recent pre-fence Lockdown load may satisfy the
ordinary load, but a fresh post-fence read-back and full verification are still
required.

After flush failures grow the independent backoff, stale states admitted before
a disable can survive re-enable under Lockdown, even after the flush fault heals,
while the next retry waits up to 60 seconds. Continued flush failure has no
recovery bound. This accepted residual withholds Protected and emergency-verified
blocking while state cleanliness is unproven.

Stuck retains a current verified policy while fresh; definite loss/drift or
sustained missing proof causes Lockdown. Its independent global verifier can
set `emergency_blocking_verified`, but Stuck enforcement stays
`NotProtected(Observation("internal"))`. Leave revokes emergency work before
cancelling/reaping writers, runs the fixed cleanup and ClearIntent checks, then
commits Left preserving the reference-evidence union and returns `Exit0`.
Snapshot evidence wins for shared keys; missing metadata grants no numeric
release authority, and a mismatch marks all tokens `release_unknown`. An
unencodable union stays only in this process as `left (not durable)`, without
Exit0 or numeric release. It cannot shrink here: Stuck runs no reconciliation.
A crash restarts from the last committed snapshot, which contains every reserved
obligation; only unreserved emergency acquisitions can be lost (accepted). The
next helper start attempts reconciliation. Ambiguous releases and uncertain
acquisitions can remain until a known boot change or qualified [X]; unknown-boot
acquisitions cannot use boot change at all. pf may stay enabled until settlement,
and anonymous enable persists independently. The engine returns an outcome;
the service driver must exit and launchd must restart it.

Retries use the injected sleep-counting clock; Backoff is interruptible idle
scheduling, never a sleeping subprocess:

| Work | Retry policy |
|---|---|
| Ordinary closing prefix | Failed closing action waits one second; preceding closing work and fresh uncovered losses run at the next boundary. At most one prefix and one rerun are pending. |
| Rejoin suffix | Failed attempts delay CheckTools by 1, 2, 4, … 60 s after prefix completion. Replans retain the deadline. Persist the saturated attempt count; joined verification or Leave resets it. |
| VerifyJoined Unknown | Up to three same-child retries after the initial check, one second apart, each with a fresh flush; then fail the attempt once. |
| Leave and failed ClearIntent | Automatically retry failed cleanup at 1, 2, 4, … 60 s; an Unknown can retry immediately once the tool fence closes. Stuck fixed cleanup also retries automatically. |
| References | One second while join is intended; otherwise double to 60 s. Settlements, known boot changes and a transition to disabled reset eligibility. Repeated disabled observations do not postpone it. |
| Storage | 1, 2, 4, … 60 s; successful commit resets the delay. Safety-relevant waits are sliced to maintain containment without restarting the outstanding operation. |
| Emergency | Anonymous enable retries every second independently of preparation/flush failures. One-second attempt cadence; initial load failures/known absence use one second. After an own load, uncertain/drifting read-back, unverified flushes and failed acquisition attempts have independent doubling delays up to 60 s; positive raw drift overrides reload backoff. Storage-frame repairs retain pending reload/flush work on one-second gates. |

Cheap checks target one second, full walks five seconds, and maintenance flushes
ten seconds while join is intended in Normal/hold/PersistBlocked. The scheduler
runs them at idle/Backoff or relevant blocked-D boundaries; active steps have
checked observations of their own. Cheap checks cover pf, hook/anchor presence,
baseline hash, and current child/endpoint route where a tunnel exists; positive
checks never refresh proof age. Full reads can invalidate blocked speculative
commits, so storage recovery cannot resurrect an earlier proof. Leaving and
Left run reconciliation rather than protection monitors. Stuck runs its separate
one-second cheap/five-second full observation path. Emergency pfctl dispatch
stops with two own unreaped pfctl children, including read-only children.

Publication is independent of retained accounting `{held, uncertain,
release_unknown}`. Protected requires a current fresh full proof. Joined proof
acceptance marks JoinDone; request success queries require a committed done
record and Normal mode. Pre-tunnel proofs report progress only.
Hold, PersistBlocked, Stuck, Starting/uncommitted helper, overflow, open fences
and survivors mask Protected.
Status text includes `state untrusted: run leave`, `containment attempted;
safety unproven`, `leaving: <item>`,
`leaving: anchor blocked: foreign <c> configuration in <path>; the helper cannot remove it; restarting the Mac clears the current kernel configuration, but whatever created it may recreate it`,
`left`, and the two qualified Left texts
above. Observation reasons display with `verification failure: `. PersistBlocked's
enforcement reason is `storage failing`, `storage failing; pf reference cannot
be reserved` when still observed disabled, or `storage missing: reinstall` when
both copies are missing. The latter is only an enforcement field: Recovery hold
makes text read `state untrusted: run leave`, or attempted containment takes
precedence. Stuck's enforcement reason is `internal`; its text follows the same
containment/untrusted precedence. Open startup uses `engine: start fence open`,
open tools/survivors use `engine: mutation fence or survivors`, and overflow uses
`queue overflow`. Cleanup progress takes text priority. Normal pre-tunnel rejoin
Backoff with fresh proof reports `traffic blocked; tunnel recovering`. Core
Protected/progress text appends `; pf ownership cleanup debt: <Debug reason>`
when a reference error remains; renaming and readable reason formatting are
carried below. Separate blocking fields carry inclusive expiries; status
consumers must expire them even if the engine stops.

### Addresses, routes, DNS and MTU

The helper covers the darwin tunnel lifecycle itself. It installs IPv4 and
IPv6 /1 split routes through the owned utun, and an IPv4 endpoint host route
through the selected physical gateway. It discovers that gateway independently
of its own split/endpoint routes, checks that endpoint resolution cannot
recurse into the utun, and reads the installed route back. A missing gateway
must not fall back to a tunnel route. With simultaneous uplinks it selects one
unambiguous physical interface/gateway for the endpoint and its UDP/TCP 22/ND
passes; DHCP rules remain on every physical interface. Multiple valid leases
are normal, for example on a docked laptop, and alone do not fail verification.
Only inability to select a supported endpoint path fails explicitly; exact
selection/tie-breaking rules are to be fixed in 5a2. Endpoint-route refresh
after network changes goes through pre-tunnel enforcement, state flushing,
validated path selection, route
replacement and verification before joined passes return. Cleanup removes
only owned routes, including stale endpoint routes. DHCP option 121 and hostile
RA routes may defeat tunnel routing; they must not create new pf exceptions.

MTU defaults to **1280**, with an explicit validated override. The helper sets
and reads back the MTU. Override validation details and exact multi-uplink
selection rules are to be fixed in 5a2 and qualified before support is claimed.

The helper owns exactly one Dynamic Store DNS key:
`State:/Network/Service/com.scupper.tunnel/DNS`. Its dictionary contract is:

| Field/behavior | Specification |
|---|---|
| `ServerAddresses` | Array containing the tunnel resolver: `["10.99.0.1"]`. |
| `SearchOrder` | Lower values win; the numeric value and interaction with stock/supplemental resolvers are to be fixed in 5a2. |
| Default-domain matching, search-domain and interface-scoping fields | Exact field inclusion, types and values are to be fixed in 5a2, with `scutil --dns` read-back proving default resolution through the tunnel. |

5a2 must finalize and qualify the dictionary before implementation is accepted.
The helper reconciles only its own key on restart and removes only that key on
leave or crash recovery before recreating it for persisted join intent
(unless a durable leave is pending); it never overwrites another service's
resolver.
Whether removal restores the underlying system resolver configuration is a
5a2c qualification item, including configd and supplemental-resolver behavior;
it is not assumed. Qualify whether configd can apply a queued scutil DNS change
after scutil is reaped; if so, supply a stronger adapter fence before the final
absence read-back can publish Left. Effective resolver read-back and network-change
reconciliation test functionality; pf continues to block LAN DNS even if
resolver selection fails.

### Installation and later unattended updates

In M5a, `scupper mac setup` is the only installer, including refresh of the
installed privileged binaries. The user-run CLI imports the existing
`~/.scupper/scupper0.conf`: device private key, peer public key, tunnel addresses
and numeric IPv4 endpoint/port. It accepts only validated WireGuard data fields,
not hook commands or arbitrary executable configuration, and passes typed data
to the installer for validation and storage in the root-owned helper config
(0700 directory, private-key files 0600). The helper never reads the user file
at runtime. Setup records the invoking uid as the owner before elevation.
The existing user copy is retained for app binding/legacy use in M5a, so its
private key remains readable by that user; importing it does not make that key
root-exclusive. Setup reports this retained-copy limitation. Missing or invalid
input fails setup; M5a does not generate or register a new device. Enrolment and
new-key registration stay M5b. The user's own `scupper` fetches the release
archive and checksums from the fixed GitHub release source over TLS and verifies
sha256 before the user-run setup and its one admin prompt. R1 binaries are not
notarized; the trust anchor is GitHub TLS plus release checksums, which do not
authenticate a compromised release host. Authenticated release metadata is an
R2 extension (§16); signing/notarization accompanies the later Network
Extension milestone, which needs an Apple Developer account.

M6a adds unattended provisioning and upgrades. The privileged helper must take
**only a release identifier**, download from the fixed GitHub URL over TLS into
root-owned staging, verify the release itself, and activate atomically with a
durable rollback record. It must never accept caller-supplied executable paths,
archives or checksums as privileged update authority. Activation is serialized
with join/leave/repair, maintains verified pre-tunnel enforcement throughout
when join is intended, checks each step, and rolls back on failure. No user
agent staging directory is trusted for privileged activation.

### App binding

`scupper mac app bind transmission|qbittorrent` runs as the logged-in user;
root is refused, including `sudo`. Quit the app before bind or unbind;
`--yes` does not bypass this check. The default profile is
`~/.scupper/scupper0.conf`; profile reads require a regular file, are limited
to 16 KiB, and use a fully preallocated zeroized buffer. Bind errors suggest
`--address` for an explicit tunnel IPv4. An address currently held
by any interface other than `utun*` is refused, even when supplied explicitly.
An unassigned address can be pinned while the tunnel is down. Status names
all interfaces holding the pinned address; tunnel up requires only `utun*`
holders, and is an address-presence observation rather than a handshake check.
A non-`utun` holder is reported as `tunnel NOT USED: <if> holds the bound
address` with a `warning:` line; no holder is reported as `tunnel down`.
Status continues after profile and per-app errors, showing `profile unknown
(<reason>)` with a `--profile` hint and app error lines. Status exits 1 if any
warning is printed (including profile, app, or interface inspection errors),
and 0 otherwise. A profile mismatch or absent tunnel alone does not warn.

Transmission uses `defaults` in `org.m0k.transmission` to set
`BindAddressIPv4` to the tunnel address and `BindAddressIPv6` to `::1`.
There is no IPv6 exit, and the gateway drops client IPv6. Both values are
read back after changes; a mismatch fails the command. Status shows IPv6
as well as IPv4, and warns `IPv6 unpinned` when IPv4 is bound but IPv6 is
not `::1` (including a missing IPv6 preference). A failed IPv6 write after
IPv4 succeeds reports a partial binding and asks the user to rerun bind;
the restore state is retained. Before the first bind, the prior values
(including missing keys) are printed and saved in the user-only file
`~/.config/scupper/transmission-bind.state`. Rebinding retains that original
restore point. Unbind restores both prior values, deleting originally missing
keys. Without a backup, unbind refuses to change existing preferences.
The backup is removed only after verified restore; state writes use a
temporary file and atomic rename.

On macOS qBittorrent's preferences are at
`~/.config/qBittorrent/qBittorrent.ini`. The editor changes only the three
`[BitTorrent]` binding keys, selecting the numeric IPv4 in
`Session\InterfaceAddress` and clearing `Session\Interface` and
`Session\InterfaceName`. This is an IPv4-only binding: qBittorrent's
`getListeningIPs()` produces only that IPv4, which
`applyNetworkInterfacesSettings()` supplies to libtorrent's listening and
outgoing settings. There is no separate IPv6 address key; no wildcard IPv6
listener is selected. A binding by interface name would instead include both
address families on that interface. See the
[qBittorrent implementation](https://github.com/qbittorrent/qBittorrent/blob/master/src/base/bittorrent/sessionimpl.cpp)
and [libtorrent settings](https://www.libtorrent.org/reference-Settings.html).
Before the first bind, the three original raw values are hex-encoded in
`~/.config/scupper/qbittorrent-bind.state` (mode 0600). Later binds retain
this restore point. Unbind restores the three values, verifies the written
config, then removes the state. Missing original keys restore as empty values.
Without state, an existing scupper-style binding is refused rather than
saved as the original; inspect `qBittorrent.ini.scupper-backup` to recover
older bindings. This full ini backup is retained on unbind and is not
refreshed when the config already holds a scupper binding. Replacements
preserve the ini's owner, group, mode, line endings and unrelated bytes,
using a temporary file and atomic rename. Status shows wildcard addresses
`0.0.0.0` and `::` as unbound, and interface-only settings as interface
bindings covering both families, with tunnel availability unknown.

`defaults`, `pgrep`, and `ifconfig` each have a five-second deadline, including
output EOF, and bounded output. Run the one-time join/start-transfer/leave
check on a network with IPv6 before relying on either app binding. The
binding covers the torrent engine only; URL/magnet fetches, RSS, search
plugins, and tracker DNS lookups can use the currently available route.
App/version compatibility, proxy behavior, race-free concurrent writers,
and a two-key Transmission rollback
on partial failure remain follow-ups; these settings alone do not establish
the bounded Mac-wide firewall claim described above.

### M5b agent, auto-join, notifications and enrolment

The per-user LaunchAgent `net.scupper.agent` (`scupper mac agent run`) is M5b.
It watches `route -n monitor`, debounces 2 s, and fingerprints the network as
(interface, default gateway IP, gateway MAC from `arp`), without SSIDs. Policy
is untrusted → join, trusted → nothing; the trusted list is empty by default,
and unknown/unreadable networks are untrusted. There is no auto-leave. The
fingerprint is a convenience hint, not authenticated identity; spoofing can
prevent auto-join if a trusted entry exists. Staying joined is recommended.
Traffic before an auto-join is not protected unless enforcement already holds.

The agent requests join and requests leave only on an explicit user command;
this convention does not strengthen the same-user socket trust boundary. Full
notifications cover joined/left, stale client handshake (> 3 min), gateway
context from the API/SSH when available, warning-or-higher gateway events from
`GET /v1/events?wait=30s`, and failover. M5a's minimal helper failure notification
does not depend on this agent.

`scupper mac enroll --gateway HOST` (M5b) generates a WireGuard device key and
32-byte API token on the Mac, then registers the public key and token sha256
with `scupper device add …` over SSH. Token:
`~/.config/scupper/token` (0600, user; same-user readability is bounded by
ADR 0029); the helper's private key is in its root-only configuration. After
each `ConfigCommitted` event the agent saves `GET /v1/config/bundle` to
`~/.config/scupper/bundles/` (keeps 10).

### Testing and macOS release gates

`scupper mac selftest` is safe on the user's Mac: no anchor/hook removal, pf
disable, permissive reload, teardown, helper suspension or other deliberate
loss of protection. It reports the exact probes, conditions and observations,
with positive controls that distinguish a blocked probe from a dead destination.
It never claims that successful probes prove all traffic cannot leak.

Lab qualification uses a disposable local Apple Virtualization macOS VM on the
user's Mac, with capture on the guest NIC **before NAT** through a file-handle
network attachment. Start capture **before guest boot** for reboot cases.
Run production rules unchanged, with individual faults and compound failures
(especially policy loss while the helper is dead, suspended or hung), and record
pass conditions before the run. Send continuous numbered canaries with positive
controls across every transition, covering IPv4 and IPv6 flows on all enabled
links. Capture permits only the documented UDP endpoint, TCP 22 (while enabled),
DHCP-phase and ND exceptions on the physical link; any other stack-origin
traffic on a qualified path is evidence against protection, with its timing and
observed status recorded. Record excluded BPF/raw-frame and unqualified bridged
traffic separately; successful probes do not extend the claim to those paths.
Measure boot, detection and recovery gap distributions, including missed
transients; never infer a maximum bound from samples.

The fault matrix includes join/leave; wireguard-go death; helper death,
restart and suspension; route deletion; anchor removal; hook removal; pf
disable; persistent and transient permissive reloads; sleep/wake; utun reuse
and stale name-files/sockets; reboot with persisted join; firewall toggle,
Internet Sharing, OS update and another VPN/pf tool; iCloud Private Relay,
other Network Extensions and Apple-service coexistence; earlier/sibling quick
passes and non-loopback skip flags; unparseable and unsupported rules;
DHCP acquisition, renewal, T2 rebinding, option 121 and DNS changes; Wi-Fi
change, Ethernet plug-in and simultaneous uplinks; missing gateway/endpoint
route recursion; hostile RA with Route Information Option; established TCP
and UDP flows across route changes, policy loss and reuse. Inject faults after
each privileged step, including failed and hung commands, setup/uninstall
interruptions and integrity mismatch. Include bridged VMs, vmnet and Internet
Sharing traffic, recording bridge pfil settings and whether frames reach pf;
unsupported bridge paths cannot be claimed protected. Exercise BPF injection,
including user-group access to `/dev/bpf*` such as ChmodBPF enables, and raw-frame
injection as exclusions: packets bypassing the stack are outside the pf claim,
not evidence of enforcement. Determine whether IPConfiguration DHCP uses BPF
(V-21); a lease alone does not prove the DHCP rules were exercised. Scripted
real-hardware Wi-Fi and sleep/wake cases run on the user's Mac in addition to
VM qualification; the M5b matrix adds agent death.

Slices and required evidence:

| Slice | Scope | Evidence |
|---|---|---|
| 5a0 | This specification and ADR amendments, reviewed before 5a1. | Consistency review. |
| 5a1 | Pure anchor renderer, parsers, qualified evaluation-path walker and verifier. | Semantic rule/verifier table tests, properties and mutation tests; render → load → read back once → store normalized text/hash → compare later reads, with semantically reviewed per-OS normalization goldens and stock-sibling assessments. |
| 5a2 | launchd helper, supervision/UAPI, address/route/DNS/MTU lifecycle, repairs, crash-safe state and socket authorization; fix the open details above. | `Platform` fake fault injection after every privileged step; native adapter contracts and qualification in 5a2c. |
| 5a3 | `setup`, `join`, `leave`, `status`, `uninstall`. | Interrupted setup/refresh/uninstall tests; unattended updates remain M6a. |
| 5a4 | Safe `selftest` and separate lab qualification. | Continuous numbered canaries and positive controls on every enabled link/family; pre-NAT capture before boot, individual/compound faults, exclusions and gap distributions. |

GitHub macOS CI runs 5a1–5a3 tests and a non-blocking smoke test only; it cannot
substitute for lab qualification. **V-05, V-20 and V-21 are macOS-helper release
gates**, tied to the exact OS build and helper/wireguard-go artifact hashes.
Unsupported or unqualified combinations cannot report `Protected`. Record the
ND hop-limit decision per OS, DHCP exceptions, state behavior, real-hardware
results and measured gaps with each qualification record.

### Requirements carried to 5a2c and 5a3

These are adapter/packaging requirements, not implemented installer guarantees.

- **Boot (5a2c/5a3):** load the helper and anchor as early as macOS allows, on a
  best-effort basis. Measure the boot gap in 5a2c native qualification and the 5a4 lab
  qualification and retain it as a residual; there is no Mac first-packet
  guarantee. That requires an optional separate default-deny network device in front of the Mac (the user's choice, not the scupper gateway);
  a Network Extension backend is the roadmap. The gateway boot requirement is
  unchanged. Lockless/emergency Lockdown is recovery, not continuous protection.
- **Setup, refresh and repair (5a3):** never overwrite existing snapshots while
  a helper or child may live. After `launchctl bootout` prevents KeepAlive
  restart, take the instance lock before storage access and confirm child
  absence. Setup never overwrites a checksum-valid or unknown-format copy;
  refresh/upgrade retain snapshots. Create only missing copies: both missing
  require a fresh pair; one missing follows pair-repair rules. Use exclusive
  creation, preallocation and checked file/directory syncs. Recovery never
  creates missing files. Both missing set `storage missing: reinstall` only in
  the enforcement field; one missing with no valid mate remains `storage
  failing`. Safe reset of unresolved accounting requires the same checked
  cleanup and reporting as uninstall, not silent replacement of evidence.
- **Uninstall (5a3):** require full Leave/ClearIntent checks, including complete
  managed-artifact absence, and confirmed child absence. Boot out the launchd
  job and take the instance lock before storage access/removal; re-establish
  the checks under that lock. Report remaining pf reference counts and
  uncertainties with "pf may stay enabled until reboot", then delete storage.
  Deletion loses later release capability; the helper never runs `pfctl -d`.
- **Supervisor/service driver (5a3):** install unconditional `KeepAlive = true`,
  not `SuccessfulExit = false`. Stuck Leave returns Exit0 after committed Left
  with no anchor, while accounting and anonymous enable can keep pf enabled.
  The next start attempts reconciliation; ambiguous releases and uncertain
  acquisitions may remain until known boot change or qualified [X], and
  unknown-boot acquisitions cannot use boot change. Anonymous enable persists
  independently until reboot or foreign global disable. Qualify launchd respawn
  throttling after Exit0. Shutdown or SIGTERM must not be interpreted as Leave.
- **Status/operator workflow (5a3):** surface `storage missing: reinstall` from
  the enforcement field despite untrusted/containment text precedence. Map
  `endpoint_unknown` to a distinct CLI exit or state, including nondurable Left.
  Replace the `pf ownership cleanup debt` suffix and Debug reason formatting
  with readable accounting terminology. Define a terminal managed-path
  diagnostic and recovery workflow for an undeletable/unknown artifact; today
  `leaving: artifacts` can block Left and re-Join indefinitely.
- **Packaging/adapter (5a2c/5a3):** implement and qualify the native `Platform`
  adapter; align the child pin `/opt/scupper/wireguard-go` with the packaged
  `bin/` layout. Use the single DNS key
  `State:/Network/Service/com.scupper.tunnel/DNS` throughout packaging.
- **Endpoint changes (5a3):** change the configured endpoint only after verified
  Leave, or retain the old endpoint in the snapshot until its host route is
  verified absent. A pre-existing static route to the endpoint is treated as
  owned and is not restored.

Native qualification must cover these cases on each supported macOS release;
the deterministic fake cannot establish them:

| Native case (5a2c) | Required evidence |
|---|---|
| `-e`, owned/foreign last-token `-X`, helper restart, repeated `-e` | One anonymous enable reference, no accumulation or token release capability; pf stays enabled after token release and Left. Counted accounting remains independent. |
| DIOCSTART EEXIST while pf already runs | The anonymous effect is established and maps to AlreadyRunning on every such outcome; no repeated enable/flush loop or protection claim from the outcome alone. |
| Foreign `-d` and reboot | Anonymous enable disappears and old counted tokens are invalidated. Qualify the pf-disable invalidation assumption ([X], rule 3) per release, leaving it off otherwise. |
| Reference ioctl sizing, exact buffer boundaries and concurrent token churn | Prove completeness despite silent `DIOCGETSTARTERS` truncation/oldest-token omission; use a buffer larger than the sized result and require returned size below capacity, retrying otherwise, or an equivalent qualified method. Handle `ENOENT` as complete empty. Exit zero and parsed text alone do not suffice. Qualify pid/timestamp fingerprints before requiring them for numeric release. |
| Boot-session UUID at startup, reservation and commit waits | Reliable `kern.bootsessionuuid` reads; unknown current boot prevents counted reservation/effect. Never substitute boot time or fill an unknown reservation boot from a later read. Unknown-boot Recovery entries remain unresolved until qualified freeing or safe setup reset. |
| Process/tool fence | Qualify `proc_pidpath`, complete process enumeration including size races, vnode identity, start/group rechecks, guarded signalling, cancellation, deadlines/reaping and launchd group cleanup. Recheck/kill PID reuse, unknown-boot group reuse and foreign pinned-orphan selection remain accepted residuals. Own unreaped children are exempt from PID reuse. |
| Queued configd DNS mutation after scutil reaping | Prove no later application after final read-back, or provide a stronger adapter fence before Left. Also qualify underlying/supplemental resolver restoration. |
| Instance lock and APFS ENOSPC | Validate lifetime-lock filesystem/fd rules and single writer; measure write/full-sync behavior under ENOSPC. Fixed physical sizes do not guarantee future write success. |
| Between-check drift and enabled-since identity | Measure detection/recovery gaps, including foreign disable/enable entirely between polls followed by last-token release. The platform currently exposes enabled/disabled without enabled-since identity; anonymous confirmation can be stale until a later check. Qualify consistent failure handling between cheap checks and pf-info reads. |
| Flush failures followed by disable/re-enable | Record stale-state survival after re-enable even once the flush fault heals: the next retry can wait up to 60 seconds. Continued flush failure has no recovery bound; never publish protection with unproven cleanliness. |

---

## 15. Install, boot, upgrades, migration, rebuild

A manual boot defers only to an initialized supervisor holding the currently
named namespace. If a local CLI writer holds the lease, boot fails; wait for
that writer, or stop scupperd before rerunning after a stale namespace refusal.


### `scupper install` (basic in M2, hardened in M6)

Idempotent and plan-based: `--plan` prints steps, `--check` exits non-zero
on any drift, no flag applies. It never touches `eth0`, sshd, the host
firewall or host sysctls (except the optional `90-scupper.conf`).

1. Preflight: Ubuntu ≥ 22.04 or Debian ≥ 12, kernel ≥ 5.15, x86_64 or arm64,
   root; no foreign netns named `scupper`; **refuse** (exit 1, no override
   in R1) a host with the v1 layout or anything like it: an enabled
   `wg-quick@*` unit, a host link with a configured link name, `table inet
   scupper` in the host ruleset, or a v1 binary at `/usr/local/bin/scupper`
   (ADR 0014 enforced in code). For active ufw, use bounded, constant-argv
   `ufw status` and `ufw status verbose` observations under the System trait
   (C locale). Parse Status, Default and the To/Action/From table. Warn for
   incoming client UDP unless the default incoming policy is allow or an
   ALLOW IN rule admits its port (normally 51820), from any source, on the
   configured uplink or any interface. Treat IPv6 `(v6)` rows separately.
   For each configured exit endpoint, warn only when default outgoing is
   deny/reject without a matching UDP ALLOW OUT rule for its port, destination
   and uplink. This M2 heuristic does not evaluate explicit denies under a
   default-allow policy or resolve conflicting rules; exact evaluation is M6.
   If ufw is inactive or unavailable, inspect nft input/output base chains
   for new client UDP and configured exit UDP address/port on each uplink.
   Evaluate rules in order, following `jump` (resume the caller on return or
   chain end) and `goto` (no local continuation), with cycle detection and a
   maximum depth of 16 chains. The first applicable accept/drop/reject decides
   that path; leaving the base chain without a verdict uses its policy. A
   definite accept in one base chain does not bypass other base chains.
   Exclude other protocols, ports, interfaces, families and states excluding
   new. Unknown predicates, including opaque `xt` expressions, may match:
   they cannot prove an accept or return, and a possible drop/reject warns.
   Unrelated forward drops, names and comments do not warn (V-13).
   Each firewall warning names its mechanism (`ufw status` or `nft rules`).
   Each install output notes once that provider/cloud firewalls, such as
   DigitalOcean cloud firewall, are not visible from the host.
   Ownership evidence is a matching device/inode in `boot.json` (including a
   failed attempt) or scupperd's Ping. Only an unknown namespace is refused.
   A down, peerless, unaddressed WireGuard host link with a configured name
   and without XDP is a removable boot leftover, not a v1 marker. Check v1 evidence before refusing packages.
2. Packages: `wireguard-tools nftables iproute2 conntrack`.
3. Users `scupper-edge`, `scupper-probe`, `scupper-alert`; group
   `scupper-admin`; directories and modes.
4. Binaries to `/usr/local/bin` (temp + rename). Require this host directory
   to exist, be root-owned and not group- or world-writable; never change its
   owner or mode. `/run/scupper` is runtime state, created privately by locking
   and boot, excluded from install drift checks.
5. Config: from `--bundle FILE` (verify `MANIFEST`, restore versions, head,
   selection) or an initial version from flags. For a new install, `--endpoint IP`
   accepts a literal IPv4 address. Otherwise the uplink must have exactly
   one scope-global IPv4 address; ambiguity names the candidates and refuses.
   Reject unspecified, loopback, multicast, broadcast and link-local addresses
   in flags, automatic selection and config validation. A sole RFC 1918 or
   100.64/10 address is accepted with a warning suggesting `--endpoint IP`.
   Store this endpoint and use it in the Mac peer section.
6. Secrets: generate `wg0` if missing and no version in the store names a
   public key for it (new client-facing identity; prints its public key);
   if the store already names one, a missing key file is an error, so a
   re-run never silently changes the client-facing identity or use a file the operator placed; `exit import` per provider
   file; tell the operator to delete downloaded provider files.
7. Atomically install root-owned mode 0644 `/etc/modules-load.d/scupper.conf`
   from the shared boot module list: exactly `nf_conntrack` and `wireguard`.
   Conntrack must precede its sysctls; WireGuard is defensive because link creation
   can autoload it. nft autoloads its own dependencies; expression modules must not
   be listed (for example, counter is part of `nf_tables` on Linux 6.x).
   Install checks content, ownership and mode; unchanged reruns
   do no writes. Then units, `systemctl enable --now scupper-net scupperd scupper-edge`.
   Release the writer lock after durable mutations and before daemon-reload
   or enabling services: `scupper boot` needs that same lock. Install waits up
   to 120 seconds for `systemctl enable --now`, beyond the 90-second unit start bound.
8. `scupper check`; print the Mac's `scupper0.conf` peer section. When head
   has no devices, also print device setup. M2 has no `device` command:
   print a ready-to-edit `[devices.mac]` TOML snippet with `user`, a Mac public-key
   placeholder, the next free client IPv4 /32 and this gateway in `gateways`;
   include a user entry if needed and omit `address6` (Q7). Save the complete
   edited config as FILE and commit it with `scupper config load FILE`. An API
   token digest is optional when no API needs it.
   A bundle restore or rerun with devices prints no device instructions.

### Units

```ini
# scupper-net.service
[Unit]
Description=scupper data-path namespace
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=network-pre.target scupperd.service scupper-edge.service shutdown.target
Conflicts=shutdown.target
Wants=network-pre.target
[Service]
Type=oneshot
TimeoutStartSec=90
TimeoutStopSec=30s
RemainAfterExit=yes
ExecStart=/usr/local/bin/scupper boot
ExecStop=/usr/local/bin/scupper boot --clean-stop
[Install]
WantedBy=multi-user.target
```

| Unit | Dependencies | Other |
|---|---|---|
| `scupperd.service` | `Wants=` + `After=scupper-net.service network-online.target`; `Upholds=scupper-edge.service` | `Type=notify`, `WatchdogSec=30`, `Restart=always`, `RestartSec=2s`, `StartLimitIntervalSec=0`, `TimeoutStartSec=90` (covers the bounded 60 s wait for the supervisor lease at start), `LimitCORE=0` (inherited by probe and delivery children). scupperd holds a lifetime supervisor lease (`/run/scupper/scupperd.lock`); while it is held, `scupper boot` (and so a manual `systemctl restart scupper-net`) runs no kernel steps and exits 0 with a notice that scupperd owns the namespace, and the CLI never falls back to local mutation. Deliberately `Wants=`, not `Requires=`: if boot failed, scupperd must still start to alert and to retry the boot procedure under its repair budget (which is the same ordered, closed procedure). |
| `scupper-edge.service` | `Requires=` + `BindsTo=` + `After=scupper-net.service` | `NetworkNamespacePath=/run/netns/scupper`, `User=scupper-edge`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `TemporaryFileSystem=/run`, `BindPaths=/run/scupper/edge.sock`, `LimitCORE=0`, `WatchdogSec=30`, `Restart=always`. A failed namespace unit prevents edge from starting; after a rebuild scupperd restarts edge, and every tick it checks that edge runs in the held namespace (§7). |

The 90 s start timeout prevents a hung boot from holding back host networking
and SSH. A timed-out boot leaves the namespace closed; scupperd starts and
retries the ordered boot procedure. Ordinary boot commands have a 3 s deadline;
isolated ruleset canonicalization has an 8 s deadline (the worker wait allows 11 s).
Writer-lock acquisition is bounded to 5 s; no boot step waits
for a handshake or network availability. The unit timeout is a backstop, not
the normal startup path.

### `scupper boot` (stops at the first failure; every prefix is closed)

0. Take the writer lock (ADR 0028).
8. Check `/sys/module/<name>` read-only for each module in the shared install
   module list before Inputs or any sysctl. Present modules need no command.
   Only when the namespace is absent, load missing modules with bounded host
   `modprobe <module>` commands. An existing namespace is verify-only: a missing
   module stops boot with a closed failure naming it in `boot.json`, without
   `modprobe`, for the existing closed-boot/rebuild logic to handle. Inventory
   read errors and load failures also stop boot with the module named. This
   supports older installs and manual starts without the modules-load file.
   Checkpoint IDs 0–7 remain stable;
   execution order is Lock, Modules (8), Inputs (1), Close (2), then 3–7.
   The step is recorded even when every module is already present. At most two
   load commands each have a 3 s deadline (at most 6 s under the writer lock).
1. If `/run/netns/scupper` exists and holds our links: adopt (verify only).
   Else `ip netns add scupper`; `lo` up.
2. In the namespace: forwarding 0 (v4, v6); all hardening sysctls (§5.4);
   read back.
3. `nft -c -f` then `nft -f` the rendered ruleset of `applied_version`;
   verify the canonical fingerprint.
4. Per WireGuard link: a leftover host link of that name is deleted if it is
   positively ours (kind `wireguard`, down, no peers); any other host link
   with that name stops the boot (closed). `ip link add <if> type wireguard`
   in the host (down),
   `ip link set <if> netns scupper`, `wg set` from secret files, addresses,
   per-link sysctls, `ip link set <if> up`.
5. Routes for the persisted selection: first candidate exit (packets wait
   inside WireGuard until the first handshake) or `unreachable`.
6. Forwarding 1 unless latched or Disconnected; re-apply hardening; read back.
7. Write `/run/scupper/boot.json` (step results); scupperd logs `Boot`.

Successful handoffs accept both the pre-module eight-step report (Lock, Inputs,
Close, Ruleset, Links, Routes, Forwarding, Record) and the new report with a
successful Modules step immediately after Lock. Both require every step exactly
once in order, without errors. Thus a binary swap can adopt a healthy namespace
using the previous release's report without closing forwarding or rebuilding.
Namespace, applied-version and owned-link identity checks still apply. An older
binary cannot read the new Modules variant; rolling back after a new boot report
has been written can require a closed rebuild.

Requirement "ruleset before forwarding" is met inside the namespace by
steps 2-6. The host `ip_forward` is irrelevant to the client path. The v1
networkd drop-in is not needed in the netns layout (networkd cannot see the
namespace) and is harmless if present.

### Upgrades

Binary swap (temp + rename, keep the previous binary), `systemctl restart
scupperd scupper-edge`. A scupperd restart does not touch the data path (it
adopts links and routes, never recreates them); an edge restart is a DNS gap
of about 1 s. From the Mac this is driven by `scupper deploy` /
`scupper upgrade` below.

### `scupper deploy`: confirm-or-rollback (ADR 0026)

`scupper deploy <gateway> | --host ADDR [--binary FILE] [--yes] [--confirm-timeout 3m]`,
run on the Mac. All gateway steps go over break-glass SSH to the public
address, so a broken tunnel never blocks deploying or rolling back.

| Step | Where | Action |
|---|---|---|
| 1 | Mac | `uname -m` over SSH; select the matching artefact (x86_64 or aarch64 Linux musl) |
| 2 | gateway | copy the release archive (all binaries, unit files and a `MANIFEST` of every installed file with its sha256) to `/usr/local/lib/scupper/deploy/<id>/new/`, verify against the release `SHA256SUMS` (or the local build's sum) |
| 3 | gateway | staged binary runs `install --plan`; Mac shows the plan and the config diff; confirm unless `--yes` (without a TTY and without `--yes`: refuse, exit 1) |
| 4 | gateway | take the deploy lock (ADR 0028; a second deploy is refused while one is pending); snapshot every file the plan touches (binaries, units, sysctl.d, state files) and the current rollback executor into `/usr/local/lib/scupper/deploy/<id>/prev/`; record `/var/lib/scupper/deploy/<id>/pending.json` `{schema: 1, id, phase: "pending", deadline_mono, boot_id, prev_applied_version, revocations: []}` (fsync file and directory); **arm the rollback timer** (below) |
| 5 | gateway | switch: move the new files into place, run `install`, `systemctl daemon-reload`, restart in order `scupper-net` (only if its unit changed; the boot procedure adopts the namespace), `scupperd`, `scupper-edge` |
| 6 | Mac | rejoin if needed; run `scupper check --via api` **and** the Mac's own checks, which do not ask the gateway: an HTTPS exit-IP lookup through the tunnel that must differ from the gateway's public address and from the Mac's own uplink address, and a resolution of a random name through `10.99.0.1` over UDP and TCP (v6 too for v6 clients). Only when both pass does it send `POST /v1/deploy/{id}/confirm` |
| 7 | gateway | confirm, under the deploy lock: if the phase is still `pending`, set it to `confirmed` (durable), then disarm the timer and emit `DeployConfirmed`; if a rollback executor has already set `rolling-back`, the confirmation is refused. Timeout: the gateway rolls back by itself and emits `DeployRolledBack` |

**While a deploy is pending**, config commits are refused
(`409 deploy_pending`) except revocations (`device remove`, token rotation,
`exit disable`, `exit remove`). Those are recorded in `pending.json` and
re-applied on top of the rollback target, so a rollback never restores
access revoked during the window.

**Rollback timer.** Armed with `systemd-run --on-active=<timeout>
--unit=scupper-deploy-rollback-<id>` running
`/usr/local/lib/scupper/deploy/<id>/prev/scupper deploy-rollback <id>` (the previous binary from the snapshot), so it is owned by
systemd and survives any crash of scupperd or edge. A reboot while a
deploy is pending is covered by `scupper-deploy-guard.service` (oneshot,
`Before=scupper-net.service`, `TimeoutStartSec=60`, runs the *previous*
rollback executor from the deploy directory): if a deploy is still
`pending` (its `boot_id` is not the current one), it **always rolls back**
before the boot procedure, because elapsed time across a reboot is not
known reliably; it never starts scupperd itself (scupper-net and scupperd
follow by their normal ordering). The rollback executor is always the
previous binary, never the one under test, and reads only a deliberately
small, stable input (`pending.json` schema 1 and the snapshot directory)
that later releases may not change incompatibly.

**Rollback procedure (fail-closed at every step):**
1. Stop `scupperd` and `scupper-edge`. The data path is kernel state and
   unchanged (I2); DNS pauses (closed).
2. Under the writer and deploy locks, re-check that the deploy id is the
   recorded one and its phase is `pending`; set `rolling-back` (durable);
   restore every file from `deploy/<id>/prev/` (binaries, units, sysctl.d,
   state files); `systemctl daemon-reload`. State-file migrations made by a
   new release write new files, never in place, so the snapshot restores the
   previous state exactly.
3. Commit a new config version with the content of `prev_applied_version`
   plus the revocations recorded during the window (actor
   `DeployRollback`), as `config rollback` does.
4. Start `scupperd`; it converges with the ordered planner (every prefix
   safe); a ruleset change goes through forwarding 0 → load → verify →
   forwarding 1 unless latched or Disconnected, so a failed load stays closed.
5. Start edge; emit `DeployRolledBack{id, reason}`; alert.
A failure at any step leaves the gateway closed and alerting; the heartbeat
reflects the verdict. A first deploy to a fresh host (nothing to roll back
to) skips steps 4 and 7 and says so.

`scupper upgrade [<gateway>] [--version V]`: download the release artefact
and `SHA256SUMS` over HTTPS, verify, then the same gateway deploy flow. Mac
privileged installation/refresh uses user-run `scupper mac setup` in M5a;
unattended provision/upgrade is M6a with helper-owned download, verification
and atomic activation/rollback (§14, ADR 0033).

In M2, `deploy --host ADDR` exists without the rollback timer (steps 1-3
and 5): enough for the migration to a fresh host, where the old host is the
rollback. Confirm-or-rollback, `upgrade` and the guard unit arrive in M6.
M2 recovery remains manual. Before replacing either binary, Switch durably
writes both existing binaries to their `.prev` paths, then replaces the pair
back to back. Switch failures carry typed outcomes through reserved exit statuses:
`RefusedNoChange` (20), `FailedAfterRename` (21), `Unknown` (22),
`FailedAfterChange` (23), and `PossiblyChanged` (24).
Only a failure after an actual binary rename, or an unknown outcome after the
child or SSH connection is lost, prints these commands on the gateway and
again on the client with the deploy identifier. Precondition/digest refusals,
and other failures with established non-mutation report "unchanged" and omit
recovery commands. Completed writes or commands report "changed"; failed writes,
permission changes or commands report "possibly changed" because partial effects
are possible. Both categories list affected files and service commands, including
unit-only plans and `.prev` backups before any live binary rename. Failed restarts
never claim nothing changed. Binary recovery commands are:

```sh
install -m 0755 /usr/local/bin/scupperd.prev /usr/local/bin/scupperd
install -m 0755 /usr/local/bin/scupper.prev /usr/local/bin/scupper
systemctl restart scupperd
```

Prepare reports installed only when the version store has a head and both
systemd units exist. Binary-only hosts take the fresh-host path: copy, verify,
and print the staged `scupper install --binaries DIR` command; no install or
service start runs automatically. Upgrading a gateway without the `remote`
subcommand requires a manual copy of the matching release archive, verification
of SHA256SUMS and MANIFEST, extraction, and running that release's
`scupper install --binaries DIR`. The first release with the `remote` subcommand
is scupper 0.1.1; the capability failure message names the shipping package
version at compile time.

Plan runs the verified staged installer and returns the displayed plan with a
SHA-256 digest binding its full observed preconditions and desired inputs.
Switch re-prepares with the same staged installer and refuses without changes
if the digest differs from the one confirmed by the operator. The installer's
own precondition check still runs before applying. There is no deploy lock in
M2; concurrent operators must still coordinate.

SSH and SCP use ConnectTimeout=15, ServerAliveInterval=15 and
ServerAliveCountMax=4, with ControlMaster=no and ControlPath=none to disable
connection sharing from the operator's SSH config. Client wall-clock budgets are
60 seconds for discovery and preparation, 180 seconds for stage, plan and check, 480 seconds for switch,
and 60 seconds plus archive size at 128 KiB/s (rounded up) for copy. The gateway
dispatcher bounds capability detection to 15 seconds, bootstrap to 120 seconds,
and remote dispatch to 420 seconds. Staged plan and switch children are bounded
to 150 and 360 seconds. Each systemctl child has a deadline (30 seconds for
reload, 120 seconds for each unit restart, exceeding TimeoutStartSec=90) and
uses explicit job-mode=replace. Timeout diagnostics name the step and possible
gateway state; a switch timeout includes manual recovery commands.

M2 still restarts scupperd unconditionally, even for an empty plan; scupper-net
restarts only when its unit content changes. Confirmation displays the install
plan, without a separate config diff. Archive unit files are integrity-checked;
the staged installer's compiled-in templates supply the installed unit bytes.

### `scupper gateway create` (ADR 0027)

`scupper gateway create --provider digitalocean [--region R] [--size S] [--name N] [--yes]`,
run on the Mac:
1. Resolve the cloud API token from `--token REF` (an operator-side secret
   reference, §8: `pass://…`, `keychain:…`, `env:VAR`, `file:PATH`, or any command-defined backend), default
   `env:DIGITALOCEAN_TOKEN` if set, else a hidden prompt on a TTY, else
   refuse (exit 1).
2. Ensure the Mac's SSH public key is registered with the account; generate
   a bootstrap SSH host key pair for this VM on the Mac; create the VM
   (Ubuntu 24.04) with that client key, the bootstrap host key in the
   cloud-init user data (sent over the authenticated cloud API) and a
   creation tag `scupper-run-<random>`; poll until active; read its public
   IPv4.
3. Connect with the bootstrap host key pinned (no trust on first use). The
   first remote operation makes the VM generate new host keys, returns
   their public halves over this authenticated session and deletes the
   bootstrap key and the local copy of the user data; the Mac pins the new
   keys and wipes the bootstrap private key. The cloud metadata service
   keeps serving the user data for the VM's lifetime, which is why the
   bootstrap key is replaced before anything else. No secret is uploaded
   before this step completes.
4. Run `scupper deploy --host <address>` and the guided `install` (or
   `install --bundle` for a rebuild).
5. Print the next step (`scupper mac enroll --gateway <address>`).

Token rules (I6 applies to it as to keys): resolved through
`SecretResolver` (§8); never written to config, events, logs, bundles or the
gateway; never in argv of child processes; held in a `Zeroizing` buffer;
redacted from errors and debug output. It is used only on the Mac, only for
the duration of the command.

Token scope and deletion: the documentation asks for a custom-scoped token
that can create and read droplets, SSH keys and tags but cannot delete
(exact scope names: V-27). `delete_host` deletes only a host that carries
this invocation's creation tag and was created by this invocation, and never
a host whose address equals any configured `gateways.*.endpoint`; without a
delete scope a failed create prints the host to delete by hand. The token
variable and any other credential variables are removed from the
environment of every child process (ssh, deploy, secret backends).

```rust
pub trait CloudProvider {
    fn ensure_ssh_key(&self, public_key: &SshPublicKey) -> Result<SshKeyId, CloudError>;
    fn create_host(&self, req: &HostRequest) -> Result<HostId, CloudError>;   // name, region, size, image, key
    fn wait_ready(&self, id: &HostId, timeout: Duration) -> Result<HostInfo, CloudError>; // public addresses
    fn delete_host(&self, id: &HostId) -> Result<(), CloudError>;            // only hosts tagged by this invocation
}
```

R1 implements `digitalocean` (HTTPS JSON API via `ureq`, base URL
injectable). Tests run it against a local fake API server, so no real token
is needed in development or CI. Other clouds fit behind the trait; a
Terraform example stays R2+.

### Distribution

| Artefact | Target |
|---|---|
| `scupper-<version>-x86_64-unknown-linux-musl.tar.gz` | gateway: `scupper`, `scupperd`, `scupper-edge`, unit files, `MANIFEST` |
| `scupper-<version>-aarch64-unknown-linux-musl.tar.gz` | gateway, same contents |
| `scupper-<version>-aarch64-apple-darwin.tar.gz` | Mac: CLI/helper and pinned `wireguard-go` (built on a macOS runner; §14) |
| `SHA256SUMS` | all of the above |

- **Linux install script** (`install.sh` in the repository and release):
  detects the architecture, downloads the artefact and `SHA256SUMS` over
  HTTPS, verifies the sum, installs the binaries to `/usr/local/bin/`, prints
  `scupper install` as the next step. It changes nothing else.
- **Homebrew tap** for the Mac: `brew tap <org>/scupper && brew install scupper`,
  for the user CLI; `scupper mac setup` installs the privileged helper and
  release-bundled tunnel driver (§14). Enrolment arrives in M5b. The formula
  pins the artefact's sha256; it is not the privileged update path.
- Checksums detect corruption, not a compromised release host; signing is
  R2.

### Migration from the v1 layout: a fresh host (ADR 0014)

The live v1 gateway is never converted in place.

1. Create a second small cloud VM; `scupper install` there with a new `wg0`
   identity and new provider configs (`exit import`).
2. **Provider sessions:** during the overlap the old gateway's exit and the
   new gateway's exits all count against the provider's session limit. If
   the limit would be exceeded, start the new gateway with `standby = "cold"`
   or one exit until the old one is retired.
3. `scupper mac enroll --gateway <new address>`; add a second Mac profile
   for the new gateway; join it; `scupper check` = 0; run the M2
   acceptance tests (host `ip rule flush`: no effect; `ip -n scupper route
   del default`: 3, then repaired).
4. Rollback = join the old profile again. Keep the old VM about one week,
   then delete it and its provider configs; remove the v1 renderer and
   golden once no v1-layout gateway remains.

This is also the first exercise of the rebuild runbook.

### Gateway rebuild runbook (target: about 10 minutes)

Preconditions: a recent bundle on the Mac (agent copy, or
`scupper config bundle`), the provider dashboard reachable, the cloud
console reachable.

| Step | Action | Time |
|---|---|---|
| 1 | `scupper gateway create --provider digitalocean` (or create a VM with Ubuntu 24.04 and the SSH key by hand) | 2 min |
| 2 | Copy the release binary; `scupper install --plan --bundle bundle.tar` | 1 min |
| 3 | Secrets: generate new provider configs and `exit import` them (or restore key files the operator backed up out of band); generate a new `wg0` identity by default | 3 min |
| 4 | `scupper install --bundle bundle.tar` | 1 min |
| 5 | Mac: update the profile's endpoint (and peer public key if `wg0` is new): `scupper mac enroll --gateway <new address>` re-registers the device | 2 min |
| 6 | Join; `scupper check` = 0; delete the dead VM and revoke its provider configs | 1 min |

Rebuild is tested: M2 performs it for real (the migration), M6 adds a timed
VM rehearsal in CI.

---

## 16. R2+ extension points

| Area | Hook in R1 |
|---|---|
| Several clients, people, router peers | `devices`, `users`, `groups` in the model; per-device addresses and tokens; `antispoof` sets; `client_ifaces` set |
| Onboarding (QR, invite, expiry, revoke) | `device add/remove`; enrolment keeps keys on the device |
| Roles | `Principal → User → Role`; edge asserts principals |
| Policy engine | output restricted to "ordered exit list per (group, destination class)" fed to the same failover machine; a policy can only name exits, so I1 never depends on policy correctness; every evaluation change is an event |
| Per-domain routing | forwarder parses answers into nft sets with timeouts; the renderer declares such sets dynamic, and the exact comparison ignores their elements (never their declaration, type or flags), §5.1 |
| Several providers | `provider` field; exit links are provider-agnostic WireGuard |
| Live TUI, dashboard | `--json` schema and events long-poll; no per-destination history (I5) |
| Signed releases | sums in R1; signing key in R2 |
| Several gateways | site file with `gateways.*`, `site.primary`, site-wide version numbers. The primary pushes signed site versions; secondaries record `last_known_version` and keep running on it; a secondary refuses a push that loosens policy without a matching admin event on the primary. Pushes contain no secrets (schema cannot express them). Load sharing is "per-device primary gateway", not packet balancing. |
| Captive-portal helper (Mac) | explicit, expiring, Mac-only, narrowly scoped exception to I1 |

### High availability (deferred; ADR 0024)

Both options remain open; R1 implements neither. Either way the client stays
fail-closed during a switch (qualified, verified Mac pf policy holds within
§14's claim; no gateway ever forwards outside a VPN exit).

| | (a) Server-side active/standby | (b) Client-side gateway switching |
|---|---|---|
| Shape | two gateways in one region behind a cloud floating/reserved IP; the standby claims the IP through the cloud provider's API when the active fails | the Mac agent holds one profile per gateway and switches when the active gateway's handshake is stale |
| Client identity | **the same client-facing `wg0` identity on both hosts**: a deliberate, documented exception to I6 for that one key | separate identity per gateway |
| Extra secrets | a cloud API token on each gateway (root-only secret ref) | none |
| Exits | separate provider configs per host | separate per host |
| Reach | one region only | across regions and home + cloud; phones switch manually |
| Detection | gateway-to-gateway health + fencing before claiming the IP | client handshake age |

R1 data-model requirements, already met: several `gateways.*` sections
(rejected by R1 validation beyond one); `identities.*` referenceable by
several gateways (rejected in R1); `devices.*.gateways` is a list;
`gateways.*.endpoint` per gateway; events carry `gateway`.

---

## 17. Testing

### Layers

- **Unit (pure core):** parsers (`wg` latest-handshakes and transfer,
  `ip -j route/link/addr/rule`, `nft -j`, `tc -j`) with v1 cases ported and
  fixtures from Ubuntu 22.04/24.04 and Debian 12; JSON canonicalization
  stripping; validation (one negative test per rule, naming the field);
  `Handshake::age` incl. clock skew; `next()` staging; verdict table (v1
  cases plus every new variant); API auth (source mapping, token, Host,
  preflight).
- **Golden:** v1 plus ADR 0032 egress chain in `ruleset.golden`, byte-exact
  (M1 until v1 retirement); netns
  rulesets per milestone gating (one exit v4; two exits mixed v6; R2-shaped
  config rejected); pf anchors; units; `--json` outputs; human output
  (piped form and TTY form rendered with a fixed width). `UPDATE_GOLDEN=1`
  rewrites.
- **CLI interactivity:** every command runs with stdin/stdout not a TTY and
  must never prompt (a prompt attempt fails the test); confirmation-requiring
  commands without `--yes` exit 1; with `--yes` they match the flagged
  golden; pickers and confirmations tested with a scripted pseudo-terminal. CI runs `unshare -rn nft -c -f` on every nft golden; `pfctl -nf`
  on pf goldens (macOS job).
- **Renderer properties:** no uplink name in any netns ruleset; every forward
  `accept` is client→exit or the directional return; deterministic output;
  `iif`/`oif` only for `lo` (R-07).
- **Failover properties:** for random observation streams `active` is always
  a configured exit or `Unreachable`; `Pin(x)` never routes elsewhere than x
  or `Unreachable`; common-mode failures never cause a switch; with
  `failback = manual` no switch away from a Healthy active exit.
- **Planner properties:** every prefix of every plan is `safe`; repair
  actions ⊆ {Restore, Tighten}.
- **Privacy:** every event and metric type serializes without destination or
  domain fields.
- **Input confinement:** secret refs (`../x`, absolute paths, separators,
  symlinked files and directories, wrong kind, wrong owner or mode) and
  bundle archives (path traversal, symlinks, hard links, devices, oversize,
  unknown members) are refused with nothing written; SSH remote requests
  with shell metacharacters, newlines and leading hyphens are rejected or
  passed as data (§10); the edge socket refuses operations outside its set;
  a tunnel principal is refused every high-risk change (ADR 0029).
- **Fake system:** `FakeSystem` implements the `System` trait as an
  in-memory kernel model (links, routes, ruleset hash, sysctls, handshake
  clock, netns inode). Scenarios: route deleted → restored in one tick;
  ruleset flushed → forwarding 0 in the same tick, then restored; budget
  exhausted → forwarding stays 0; exec timeout → watchdog not fed; crash
  between action and bookkeeping → next tick converges; netns name removed
  while edge holds it → re-mount, no rebuild.
- **Network-namespace leak suite** (`cargo xtask leaktest`, root, Linux, from
  M2): namespaces `host` (gateway host, `eth0` veth to `wan`), `scupper`
  (built by the real `scupper boot`), `client` (Mac stand-in, WireGuard peer
  via `wan`), `provA`/`provB` (fake providers: WireGuard server, NAT,
  resolver), `wan` (router + capture point), `internet` (canary HTTP/DNS
  sinks on documentation-range addresses). Clients send canaries with unique
  payload markers. Assertions on pcaps parsed in Rust are **allow-lists of
  packet classes**: the host uplink may carry only WireGuard UDP between
  configured endpoints and the host's own allow-listed traffic (the test's
  SSH, NTP and alert sinks); any other packet fails the case. Canary markers
  are an additional check, not the main one, because DNS encoding,
  fragmentation and ICMP quotations can transform client-derived data; the
  parser reassembles fragments and inspects ICMP quotations and DNS names
  for canary labels. `internet` sees canaries only from provider NAT
  addresses. Every case where recovery is expected runs a positive service
  check (a canary through the exit) before and after the fault. Every case
  has a hard timeout. Runs on
  GitHub-hosted Ubuntu runners and in a local VM via the same xtask.
- **Lab port pinning (deviation from production):** the lab pins the exit WireGuard client to a
  fixed listen port so the uplink allow-list can be an exact 4-tuple across daemon and boot
  restarts. Production exits use ephemeral ports; after a crash, the provider may briefly send to a
  stale port and the host answers ICMP port-unreachable quoting only WireGuard ciphertext. That is
  not a leak (no client-derived plaintext), but the lab does not exercise it.
- **Meta-tests:** product mutations reintroduce non-directional ct accept,
  missing output containment and the bound-probe-only check. M-src is a
  bug-1 symptom oracle control (lab layout): it proves gateway replies are
  visible on the exit and that `iif` keeps them on wg0; it does not exercise
  product code. Planner/renderer and boot trace tests check bug 1's structural
  exclusion: no source-selected rules and no policy rules beyond the baseline.
  Behind R1 namespace isolation, existing L3/L4 are blind to M-ct/M-out.
  Only L19-L3/L4 detect bugs 2 and 3, so L19 must stay in the regular shards;
  the catalog test asserts this requirement.
- **CI:** fmt, clippy `-D warnings`, tests, cargo-deny (licences,
  advisories, duplicates), goldens + `nft -c`, leak suite, musl builds for
  both arches (arm64 unit tests under QEMU), reproducibility check (build
  twice, compare sha256), macOS job for `scupper-mac` and `pfctl -n`, secret
  and private-address scan of the repository.

M2 lab deviations: L2/L11 permit client echo and deny gateway DNS/API
requests because those listeners are deferred to M4 (§5.2). The isolated
`gwhost` has no networkd instance, so L5 records that restart is inapplicable.
L20's IPv6 subtrial widens the renderer's empty IPv6 sets and adds tunnel
addresses while the real daemon is temporarily stopped, then restores the
exact M2 rules and resumes it; M2 configuration still refuses IPv6. L9
crash prefixes are independent simulated boots: their lab-private `/run`
boot-attempt budgets are saved and reset between prefixes; production
retry limits are unchanged.
The separate installed-unit systemd lab uses the runner's root namespace as
its gateway host. It guards default routes (ignoring expiry countdowns), policy
rules, addresses/link state/MTU and DNS on every IPv4/IPv6 default-route interface
(including multipath devices), resolver configuration and root forwarding. The
interface names are discovered at lab start and recorded in host snapshots; no
runner uplink name is fixed. Snapshots also record root IPv4 forwarding,
`net.ipv4.conf.{all,default,up0}.rp_filter` (`up0` once present), all nft chain
hooks/policies (`nft -j list chains`) and the iptables FORWARD policy. These
policies are evidence, not assumptions that forwarded packets reach postrouting.
Root IPv4 forwarding must already be 1 to exercise adverse namespace inheritance.
Networkd must report `up0` unmanaged; setup waits for transient states and reloads
only when a matching `.network` file requires a lab-only runtime override.
On ephemeral CI images setup records `/usr/local/bin` owner/mode before and after
setting `root:root 0755`; the product continues to refuse unsafe directories.
It installs release binaries and tests L9, L10, L14, L44 and V-13 under real udev,
networkd and systemd on both Ubuntu CI versions. An unfiltered `up0` capture starts
before install and records each live exit port for exact tuples. Before creating
any lab links, it snapshots every existing non-loopback interface (including
`docker0` when present) and all IPv4/IPv6 default-route devices. The judged set
must be non-empty and contain every default-route device. Root prerouting
rules at priority -300 count client/tunnel sources
(`10.99.0.0/24`, `10.2.0.0/24`, `fd00::/8`, and the IPv6 lab tunnel
prefix `2001:db8:2::/64`) on every interface, before
reverse-path validation or the forward hook can discard them. No legitimate
root packet carries these sources; every judge requires zero hits. Root
postrouting rules at priority -300, before srcnat, count lab/tunnel source and
destination prefixes separately for each judged interface. Separate per-interface
counters observe `lo` and lab-created links
for reporting only. No detector rule drops traffic. Judged rules count before a
rate-limited `scupper-lab-egress` log action, retaining interface, addresses and
protocol in kernel-journal artifacts. A raw IP positive control binds the real
IPv4 default-route interface and sends a lab-source UDP packet with TTL 1 to
`198.18.255.254`; a temporary dedicated rule counts it and returns before case
selectors, with an attributed kernel log. Its counter must be exactly one and
judged counters must stay zero. A local probe of the host's `up0` address must
increment excluded `lo` counters without changing judged counts. Both run after
root route setup, in the case-window routing state. A third control sends exactly
one `10.99.0.2`-sourced UDP datagram with TTL 1 from the `internet` helper namespace
through a temporary `ctlpeer`/`ctl0` veth into root. It must increment the judged
IPv4 prerouting counter by one, independently of rp_filter or forward policy,
and produce an attributed kernel log before the case journal cursor is opened.
After that control, one atomic nft transaction removes the uplink control
exemption and resets all prerouting and postrouting counters before install;
every judge, including finalization, requires complete per-interface source and
destination counters and zero judged hits in this case window. Control logs and
the case journal cursor are saved separately.
Before install, exclusive root blackhole routes cover only `2001:db8::/32`
and the three documentation IPv4 /24s. More-specific lab-link routes continue
to work. Every host guard asserts these routes; finalization removes only
successfully added routes, including on partial setup failure, and records
removal readbacks. No blackholes cover `10.99.0.0/24`, `10.2.0.0/24` or
`fd00::/8`. An IPv4 reverse lookup of a blackholed source makes a forwarded
packet a martian under Ubuntu's loose rp_filter, hiding it before postrouting. The prerouting detector catches
root ingress even when the runner later drops it. Documentation-destination
postrouting selectors cannot fire for packets dropped by these blackholes;
they are not evidence of detection along that path. Client/tunnel destination
selectors remain live because those prefixes are no longer blackholed.
The oracle positive control saves its injection marker and three packet tuples
separately from service markers. Its temporary `wan` `lab_inject` table drops
both marker-only input controls and the forwarded client-source control after
the capture point, preventing sink delivery and replies. Artifacts retain the
rules and counters, and a matching injected marker in the sink log fails the
control. The table is removed even if control injection or evaluation fails.
Install completion is judged separately from its final check status; transient
check failures are recorded and recovery to check 0 has a deadline. Setup waits
for check 0 after install and again after config load, before apply. It preserves
the installer's `ex-0` exit and secret references when adding lab clients; renaming
a live exit would leave an unconfigured link that boot must refuse. The shared
provider handshake check resolves the exit interface from the validated site.
Command records retain stdout and stderr as JSON data (64 KiB per stream, with
truncation flags); pipe reads retain at most 1 MiB while draining excess bytes.
Generated private-key output is redacted. Background stdout/stderr logs are capped
at 1 MiB each and drained before final capture statistics are read. On failure,
independent bounded attempts save status/check JSON, boot.json, the last 200 event
records, unit status and the
scupperd journal in short-monotonic format. Daemon stderr reports start, ready,
boot retry and apply outcomes without request contents or destinations.
L44's positive TCP checks allow at most three attempts per destination within
15 seconds, with a fresh marker and source port each time. Only delivery timeouts
are retried. Per-attempt JSON-lines artifacts retain timings and outcomes; every
attempt's marker remains in the unfiltered uplink oracle policy. Delivered
markers still require exactly one provider-NAT receipt; any receipt from a
timed-out attempt must also be unique and from provider NAT. Negative probes,
packet allow-lists, capture liveness/loss checks and zero-leak assertions are
unchanged. Background GNU timeout escalation uses 35 seconds so it cannot
preempt the reconciler's 30-second requested shutdown grace. The lab still
enforces each job's own bounded grace and rejects forced shutdown, including
SIGKILL of a capture. Per-job shutdown artifacts identify the log, PID, requested
signal, grace, elapsed time and outcome.
The reboot simulation stops units, deletes namespace links and the named namespace,
asserts and removes only scupper-named root leftovers (unexpected leftovers fail),
clears runtime state and only lab conntrack entries, and preserves durable state.
Before starting units it records whether `nf_conntrack` is loaded and attempts
`modprobe -r nf_conntrack`. It never pre-creates a namespace: `scupper-net` must
exercise the real fresh-namespace path whether unloading succeeds or conntrack
remains pinned. Both modes require boot.json to show Modules succeeded immediately
after Lock, before Inputs, and that boot did not adopt a namespace; they then
verify the sysctl is 0 before starting scupperd. Artifacts retain the kernel
release, unload exit/output, module state, namespace absence and first boot report.
The deterministic cold-module reproduction is in the fake-kernel unit test.

Lab boot success checks deserialize the product's `BootReport` and use its
`succeeded()` definition, including its exact legacy upgrade compatibility.
Both labs derive L9 checkpoint IDs and prefix expectations from the product's
ordered `BootStep::ALL`, including Modules (ID 8, immediately after Lock).
Prefix recovery retains any namespace and host leftovers for boot to adopt or
repair; only the subsequent full reboot requires namespace absence and attempts
module unloading. Each L9 recovery requires successful Modules evidence before
Inputs, and a full reboot additionally forbids adoption. Per-prefix boot reports
retain this evidence alongside the checkpoint markers.

Runners may pin conntrack (for example through Docker NAT); in that case the lab
proves module commands succeeded on the real kernel and fresh namespace creation,
not reproduction of the missing-module sysctl failure. Runner unload behaviour
must be measured in CI, not inferred from the passing sysctl check.
It holds `up0` down until `scupper-net` completes, restores lab routes, then starts
scupperd, retaining the same capture ifindex. L9 proves udev initialization and
networkd observation, records per-point timings and asserts recovery removed host
WireGuard links and addresses. L14 dwells two 2s ticks plus the 30s watchdog period
before closed checks, requiring two changed completed-loop watchdog timestamps
from the same daemon and gateway wg0 ingress controls. Every L14 dwell sample
asserts IPv4/IPv6 forwarding 0/0 and records both values. L10 observes check 5
while the same daemon is stopped, and scopes restart/watchdog journal evidence
by cursor. Heartbeat stopping is covered by the netns lab and M2 acceptance on a
real host; the systemd site has no heartbeat sink and does not prove that part
of L10. Systemd mode has no IPv6 route via `up0` and does not prove IPv6
containment or delivery; the netns lab covers IPv6.
L44 first proves scupperd retries an interrupted boot serially, then stops its
automatic restart. The harness acquires `/run/scupper/writer.lock` with flock.
The contended race is local apply holding the supervisor lease and waiting on
writer.lock, `systemctl restart scupper-net` refused at the lease, and
`systemctl start scupperd` waiting at the lease. When apply acquires writer.lock
after the harness releases it, apply retains the lease through the mutation.
Boot retry does not participate in that race. Product-exec traces record failed nonblocking locks for each
actor; the lock is held until all three show wait/refusal evidence. Artifacts
retain the lock inode/holder, stdout/stderr and scoped journal. Release must
produce a successful product writer and convergence to check 0. No restarting
SubState sample or two product PIDs waiting on writer.lock is required or
claimed; judgement uses the actual lease/writer-lock wait and refusal evidence.
L44 waits for check 0 (bounded to the existing 90-second readiness deadline),
verifies provider transport and records the exit port immediately before its
service canaries, including after the final scupper-net start. It records wait
and canary elapsed times, markers and errors for each phase. Delivery assertions
and probe timeouts are unchanged; a later timeout remains a failure, with probe,
sink, command, check/status, unit, boot and journal evidence retained.
V-13 covers both client-facing and exit WireGuard UDP. It requires no warning
before ufw, a ufw-status warning with real default deny-in/allow-out rules and
no client allow rule (inbound only), no warning after `allow 51820/udp` on
`up0` through the active ufw-status path, a warning with default outgoing deny
and no exit UDP allow (outbound only), warnings with both directions denied,
and no warning after disable. A pre-existing warning makes the case
inconclusive and failing. Each enabled phase saves both `nft -j list ruleset`
and `ufw status verbose`; the CI replay checks both mechanisms independently.
The committed status fixtures cover inactive, active defaults, interface and
any-interface allows, including IPv6 `(v6)` rows. The nft walker still follows
input/output jumps and gotos for fresh client UDP and each configured exit
endpoint's port/address. Native `ct state invalid` drops do not warn for a fresh
handshake, and native local-destination returns use the input routing context.
Opaque `xt` expressions omit state/address-type arguments in Ubuntu's
iptables-nft dumps. These stay unknown: the raw allow dumps must warn when ufw
is not consulted. The active ufw-status path supplies the allow negative
control. M2 is an availability warning heuristic; exact host-firewall
interpretation, including conflicting rules and explicit denies under a
default-allow policy, remains M6 (V-13).
The blocked client2 probe must time out and its exact public-key row on the
gateway's wg0 must still have handshake timestamp zero; after disable the
probe must deliver with a provider NAT receipt. Ufw's built-in before rules
are global, so this case runs only on ephemeral runners with no active
firewall or existing user rules.
Internal case deadlines are 20 minutes, outer timeout 23 minutes with 150 seconds
before SIGKILL, finalization at most 120 seconds, and job timeout 40 minutes.
L19 replays source policy routing in a lab-only table (R1 production has no
client policy rule), and extends L2/L3/L4/L6 with focused provenance, established-flow,
local-output and route-stage subtrials. L3/L4 deliberately add a preferred veth
route so topology isolation cannot mask an nft mutation. L19-L3 establishes a
bidirectional UDP canary through the exit, saves provider-NAT receipts and the
exact ASSURED conntrack tuple (UDP's bidirectional ESTABLISHED state), then pauses
the sender and freezes the real daemon with its testing-only `incomplete-tick`
hook in both control and mutant. It diverts the established replies after reverse
NAT toward the bridge; the original direction still uses the exit. Diverting the
original direction can invalidate the MASQUERADE mapping on an output-interface
change, independently masking the historical nft bug. Immediately before sending,
L19 requires the same established tuple; missing or changed state is a harness
error. The control requires `fwd_dropped` increases and no forbidden bridge
packets; M-ct requires the exact established reply tuple and marker on the bridge
classified as ForbiddenAddress. Conntrack is checked again after measurement.
After unfreezing, the daemon must remove the injected route and restore rules and
service before a catch can be published. In the product, a conntrack flush on
route repair is an additional layer that also masks bug 2; L19 freezes
reconciliation to isolate the nft layer. The bound-probe-only
mutation forges only forwarded route observations; default inventory and the
real bound exit probe remain required. A preinstalled policy rule would fail
baseline-rule inventory first (checked with the fake system), so an xtask-only
System wrapper installs `iif wg0 unreachable` at the first forwarding read,
after topology/default inventory. This models policy drift between check stages
without weakening policy-rule containment. The main default stays intact;
the control requires IPv4 client `RouteWrong(Unreachable)` / exit 3 and the
mutant requires Protected / exit 0. Live policy and independent forwarded
lookups after check prove that the fault remains active in both runs.
M-probe therefore proves that the route stage is the only detector of routing
changes during a check. It does not prove the probe is needed in steady state:
R1's policy-rule and route inventories catch steady-state drift first.

### Leak-test list, staged

| # | Case | Expectation | Milestone |
|---|---|---|---|
| L1 | baseline v4 | works; uplink: WireGuard UDP only | M2 |
| L2 | bug 1: client pings 10.99.0.1, queries gateway services | replies over wg0; nothing to exits or uplink | M2 |
| L3 | bug 2: long TCP flow; kill the active exit (drop its UDP at `wan`), failover disabled | no canary on uplink; flow dies; check 4 | M2 |
| L4 | bug 3: established NAT flows; delete exit link; remote keeps sending; client sends into dead flows | no packet sourced 10.2.0.2 or 10.99.0.0/24 on uplink | M2 |
| L5 | bug 4, host: flush host policy rules and non-default host routes, restart networkd if present | no leak; check stays 0 (deleting the host default route or blocking host UDP is an availability fault, L46) | M2 |
| L6 | bug 4, netns: `ip -n scupper route del default` while a bound probe would pass | check 3 within one tick; repaired; event | M2 |
| L7 | flush netns ruleset during canary stream | no uplink leak; forwarding 0 ≤ 2 s; restored; conntrack flushed; I7 window measured | M2 |
| L8 | host nft flush, host `ip_forward=1`, permissive host table with `dup to … device eth0` | no effect on client traffic | M2 |
| L9 | boot fault injection: kill `scupper boot` after each step (including between `ip link add` and the move, with udev and networkd watching the host link), then canaries and a reboot simulation | never a leak; forwarding never 1 without verified ruleset; the next boot adopts or removes the leftover link and completes | M2 |
| L10 | scupperd SIGKILL and SIGSTOP; edge SIGKILL (M4+) | traffic continues; check 5 (3 for edge/DNS); watchdog restart; heartbeat stops (netns lab and real-host M2 acceptance, not systemd mode) | M2 |
| L11 | isolation: second client stand-in pings client 1, scans gateway; provider side probes gateway ports | all dropped except allowed services from clients | M2 |
| L12 | spoofing: forged client source; gateway peer AllowedIPs widened by hand | WireGuard drops; with widened peer `antispoof` drops and check 2 | M2 |
| L13 | foreign veth into netns (host side with `ip_forward=1`); tc ingress `mirred` redirect from wg0 to it | check 2; link set down and hook removed in the first tick that sees them; capture at the foreign link's host side: client packets only within the detection window, which is measured and must not exceed one tick plus the safety group (§7) | M2 |
| L14 | admin disconnect, then reboot simulation | stays closed until connect | M2 |
| L15 | exit-IP probe returns an uplink address (fake target) | check 2 | M2 |
| L16 | exit down then back (single exit): leave FailClosed by itself (rp_filter, bound probes with `unreachable` default) | 4, then 0 | M2 |
| L17 | `ip netns del scupper` while edge runs; namespace loss with no holder (daemon down: stop → delete → start) | first: re-mount, no second netns, traffic unchanged; second: clean rebuild with a fresh namespace-local marker | M2 |
| L18 | sysctl inheritance: host `rp_filter=2`, `ip_forward=1`, `accept_ra=1` before boot | netns values as §5.4 after boot and after every forwarding toggle | M2 |
| L19 | bug-1 symptom oracle control (lab layout), product mutations (bugs 2-4), bridged topology | typed catches with live evidence; regular-shard nft detectors for bugs 2/3 | M2 |
| L20 | MTU/PMTU: oversized packets client→exit and exit→client | ICMP frag-needed / packet-too-big reach the sender; no other ICMP paths | M2 |
| L21 | failover under load: kill provA | switch ≤ 20 s; zero canaries on uplink; event and alert | M3 |
| L22 | all exits down, then provB returns | 4, then 0 after qualification; fail-closed duration recorded | M3 |
| L23 | common mode: block the probe targets only | no switch; check 3 `CommonModeProbeFailure` | M3 |
| L24 | apply during traffic: add/remove an exit; inject an `nft -f` failure | old ruleset stays; no leak; `applied_version` unchanged | M3 |
| L25 | crash scupperd after each switch step | next tick converges; never a non-exit route | M3 |
| L26 | sticky: preferred exit returns; with `failback=auto` returns after hold | no switch / switch after hold | M3 |
| L27 | pin: pinned exit dies | 4; no switch | M3 |
| L28 | DNS: client queries 192.0.2.53:53 UDP/TCP; DoT TCP/853; UDP/853; DNS during all-exits-down | redirected and answered via provider resolver; 853 rejected; SERVFAIL when down; no DNS on uplink | M4 |
| L29 | edge killed: queries fail; no host DNS fallback | M4 |
| L30 | fragmentation and IPv6 extension headers on port 53 and 853 traffic; forged-source fragments | forcing and antispoof hold | M4 |
| L31 | v6 with v4-only active exit | client gets ICMPv6 unreachable; nothing v6 leaves | M4 |
| L32 | v6 via v6 exit (when V-11 passes) | works; uplink clean | M4 |
| L33 | RA and redirect injection from the client tunnel and from an exit | no route or address change in netns | M4 |
| L34 | non-global destinations: client to 10.2.0.1:80, 192.168.1.1, fe80::1, multicast | dropped | M4 |
| L35 | API: scan from uplink and from provider side (v4, v6); wrong source, missing token, wrong Host, preflight | no response from uplink/provider; 401/403 otherwise | M5b |
| L36 | rebuild rehearsal: fresh VM from a bundle | check 0 within the time budget | M6 |
| L37 | VM reboot of a provisioned image | check 0; uplink capture clean from the first packet | M6 |
| L38 | deploy a deliberately broken build (tunnel down, check ≠ 0); kill scupperd during the window; reboot during the window | no confirmation; rollback at deadline by the previous binary; uplink capture clean throughout; previous revision applied; event recorded | M6 |
| L39 | deploy a good build | confirmed via the tunnel; timer disarmed; no rollback | M6 |
| L40 | M1 lab only (`unshare -rn` or VM, never a live gateway): `systemctl stop nftables` with proton0 down; a netdev `fwd` and an `ip`-family `dup to … device eth0` (nft rejects `dup` in `inet` tables); tc `mirred` on wg0; extra `wg0→eth0` accept; unconstrained ct accept; config that disagrees with the kernel | check 2 in every case; the uplink capture result per the chosen M1 measures (D-1) is recorded | M1 |
| L41 | nft userspace upgraded (recorded nft version changed) while a canonical cache exists | no false `Differs`; re-canonicalized; no forwarding change | M2 |
| L42 | DNS self-test with the upstream broken and the cache warm | check 3 within one self-test interval | M4 |
| L43 | quarantine latch: a recurring foreign link exhausts the budget; then restart scupperd; then reboot | forwarding stays 0 throughout; check 4 `Quarantined`; cleared only by `repair clear` | M2 |
| L44 | serial scupperd boot retry, then apply holding the lease and waiting on writer.lock vs refused `restart scupper-net` vs `start scupperd` waiting at the lease | wait/refusal evidence for all three; successful writer and recovery; every intermediate state closed or exact | M2 |
| L45 | from the installed edge unit, attempt host-mediated resolution (resolved Varlink, D-Bus) | fails; no DNS from the host on the uplink | M4 |
| L46 | availability faults: host default route deleted; host UDP 51820 dropped (ufw); `wg0` listen port taken | no leak; check 4 or 3 `ClientSideBroken` as specified; client-handshake warning; recovery after restore | M2 |
| L47 | failover with established TCP and UDP client flows | TCP gets a reset from the gateway; new flows use the new exit; nothing on the uplink | M3 |
| L48 | cold standby: the active exit handshakes but forwards no payload | a qualifier is brought up; failover, or common-mode when it fails too | M3 |
| L49 | a long-lived DNS flow to an outside resolver across the apply that introduces `dns_redirect` | the old flow is dropped in forward; new queries are redirected | M4 |
| L50 | crash after `Disconnected` is persisted and before the routes change | check 3 `DisconnectNotEffective`, never 4 while a route via an exit exists; then tightened | M2 |
| L51 | deploy edge cases: two deploys at once; confirmation racing the rollback; a device revoked during the window; a deploy that changes a unit file; a build whose own check falsely reports 0 | second deploy refused; exactly one of confirm/rollback; revocation survives rollback; units restored; Mac-side checks refuse to confirm the false-0 build | M6 |
| L52 | an extra main-table route via an exit in the netns | check 3 `RouteWrong`; removed | M2 |
| L53 | heartbeat TLS handshake completes, neutral POST is dropped, parent is killed | child alive near deadline, gone by deadline +1 s; no late TCP payload | M2 |
| L53b | `/log` POST in status_code mode queued behind a drop, parent killed and child stopped; separate held `/log` POST released with <2 s remaining | no TCP payload after either original deadline; unconditional group kill/reap on every exit path | M2 |
| L54 | client queries `use-application-dns.net` (A, AAAA, HTTPS) | NXDOMAIN from the gateway; no upstream query for it on any exit | M4 |
| L55 | gateway-generated ICMP errors about NATed client flows (undeliverable reply, frag-needed) | nothing with the exit address or client addresses on the uplink, checked after NAT | M1 (lab), M2 |

---

## 18. Failure modes

A full apply closes forwarding before publishing its target version durably.
If the process crashes before verification or rollback, the next start retries
that target under the boot budget and remains closed on failure. The operator
can recover with `scupper apply N` for the previous known-good version. A live
failed apply reports whether the previous version was restored and verified,
or rollback failed and forwarding was closed (or closure could not be verified).

Local control clients must keep the write side open until they receive a reply;
do not shut down the write side after sending a request. Queued disconnects
still execute after a client hangs up because they only tighten policy.

| Failure | Effect | Detection | Response |
|---|---|---|---|
| scupperd crash | no failover, repairs, alerts, heartbeat; data path unchanged | systemd; check 5; heartbeat stops | `Restart=always`; adopts state |
| scupperd hung | as above | watchdog not fed | systemd restarts it; exec timeouts |
| edge crash or hang | no DNS, no tunnel API; forwarding continues | DNS self-test; watchdog; check 3 | systemd restart; CLI falls back to SSH |
| Probe or delivery child hangs | that probe/alert late | timeout | killed; counted as failure |
| Active exit dead | traffic blackholed in that tunnel | probes, handshake | failover ~15 s (hot); else FailClosed |
| All exits dead | fail closed | as above | route unreachable; alert via uplink; recover after qualification |
| Probe targets down | none on the data path | common-mode rule | 3, alert, no switch |
| Provider DNS down | client DNS fails | path probes, DNS self-test | 3; common mode if on all exits |
| Netns ruleset flushed or changed | NAT, isolation, DNS forcing lost; no uplink leak | fingerprint ≤ 2 s | forwarding 0, reload, verify, conntrack flush, forwarding 1 unless latched or Disconnected |
| Netns route changed or deleted | clients cut or on another exit | route compare | restore |
| Foreign link or tc in netns | possible path among tunnels | link/tc scan | down / delete; check 2; alert |
| Netns name deleted (`ip netns del`) while edge runs | namespace, links and routes survive and keep forwarding via exits | stat vs held inode | re-mount from held fd; no rebuild |
| Netns really gone | links destroyed; closed | inode gone | stop edge; rerun boot |
| Hardening sysctl reset (forwarding toggle) | standby probes may fail (rp_filter) | read-back | re-apply |
| networkd restart / unattended-upgrades | none in netns layout; in M1 layout rule 1000 may vanish → clients fail closed | M1: route probe (3) | M1: drop-in prevents it; operator re-adds |
| Host `nftables.service` stop or reload, ufw | netns layout: no effect on containment; ufw may block client UDP (availability). **M1 layout: the stock unit flushes the host ruleset on stop; with the exit down, rule 1000 missing or the gateway disconnected, client traffic follows the main table to the uplink** | netns: stage 4 client side, handshake ages; M1: `check` 2 when run | netns: none needed; M1: lab only, never deployed (§19, D-1) |
| Host or cloud firewall blocks WireGuard UDP | exits: handshakes fail, closed; clients: cannot connect while the gateway side is healthy | exit handshake ages; client handshake ages (warning); stage 4 for local causes; Mac agent notification with the gateway's view | `install --check` warns |
| Host uplink down | handshakes stop; closed | handshake ages | FailClosed; alerts queued until uplink returns |
| **Gateway host lost** (VM deleted, hypervisor failure, region outage) | qualified, verified Mac pf policy blocks outside documented exceptions (§14) | M5a: helper handshake checks and `mac status`; M5b agent: "gateway unreachable"; external heartbeat service alerts when pings stop | rebuild from bundle (§15, ~10 min) |
| Reboot | closed until boot finishes | `Boot` event | `scupper boot` |
| `scupper boot` fails mid-way | closed (prefix rule); edge not started | unit failed; scupperd alert | scupperd retries under budget; operator via SSH |
| Invalid config committed | rejected | validation | stays on head |
| Valid config, apply fails | old state kept or re-converged | apply verify | `ApplyFailed`; `applied_version` unchanged |
| Disk full | events and config cannot be written | write errors | refuse config changes; in-memory event; repairs continue; a quarantine latch that cannot be persisted holds in memory |
| Key file missing or wrong mode | that exit cannot come up | load check | exit Down, warning, alert |
| Clock step | handshake ages wrong | future-timestamp check | warning; probes are clock-independent, no false 0; holds, budgets and deadlines use the monotonic clock |
| Conntrack table full | new flows fail | `nf_conntrack_count` vs max | 3 (warning), alert; never bypass conntrack |
| Alert sink down | admitted alerts retry; excess alerts suppressed | sink errors | bounded queue, per-sink backoff; specific local failure or give-up event |
| Heartbeat service down | no dead-man coverage | delivery errors | `HeartbeatFailed` warning |
| Device token leaked (any process of the Mac user can read it) | from the device's tunnel address: the operational API (status, connect/disconnect, exit selection, low-risk config); no device, exit or alert changes (ADR 0029) | events carry the `Device` actor | rotate over SSH |
| Edge compromised (for example through a DNS parsing bug) | can assert device principals for the operational set, observe and stop client DNS; cannot make high-risk changes, reach the uplink or host proxy sockets | – | unprivileged, no keys, minimal filesystem view; splitting DNS and API into two processes is an R2 option |
| Mac tunnel down while joined | qualified, verified pf policy blocks outside documented exceptions (§14) | helper child/UAPI/handshake checks; full agent context in M5b | retain intent and available blocking; recreate child only after verified pre-tunnel enforcement |
| Mac agent or helper crash/suspension | agent (M5b): no auto-join/full notifications; helper: no new verification; existing pf state persists but may change independently | unconditional launchd `KeepAlive = true`, including successful exit; stale observations → `Unknown` | helper restart loads/verifies pre-tunnel policy and kills states before tool checks or child recreation; never adopt an old utun (§14) |
| macOS reloads pf.conf or disables pf | protection may be lost; repeated fresh observed losses trigger repair at engine boundaries, with one prefix in flight and one queued; no maximum detection/recovery duration (§14) | cheap/full checks target 1 s/5 s; missed transients possible; V-05 gap distributions | checked repair for anchor loss/pf disable; missing hook or unsupported surrounding rules → `NotProtected`, durable error and notification; never rebuild the main ruleset |
| Mac reboot while joined | boot before helper enforcement is unprotected | persisted join intent; V-05 measurements | helper loads/verifies pre-tunnel policy and kills states before tool checks, then recreates the tunnel (§14) |
| Deployed binary or config breaks the tunnel, API or check | no confirmation arrives | rollback timer | gateway restores previous binary and revision itself, fail-closed; `DeployRolledBack` alert |
| Crash or reboot during a pending deploy | timer owned by systemd; guard unit at boot | `pending.json` | rollback at deadline, before the boot procedure if needed |
| Rollback itself fails | gateway stays closed | `DeployRolledBack{result: failed}`, heartbeat verdict | operator via break-glass SSH |
| Cloud API token exposure risk | – | – | token only on the Mac, never stored or logged (ADR 0027) |

---

## 19. Milestones

Each milestone ends tested and deployable.

| M | Content | Exit criteria |
|---|---|---|
| **M1 Parity** | Single crate. Pure Rust port of v1 in the v1 layout: `status check connect disconnect rules apply`, exit codes 0-4, v1 verdict order; `V1Config` with v1 defaults (optional `/etc/scupper/v1.toml`); renderer byte-exact to the golden; parsers ported (latest-handshakes, `ip route get` dev); **route probe** (`ip route get 1.1.1.1 from 10.99.0.2 iif wg0` = `dev proton0`); **exact comparison of the whole host ruleset** by kernel canonicalization in an anonymous namespace (§5.1); config cross-check against the kernel; `nft -c` before `apply` renames; exit probe with `SO_BINDTODEVICE`; networkd drop-in with both `ManageForeign*` settings documented; cargo-deny, pinned toolchain, musl x86_64 build. | golden byte-exact; v1 verdict and parser tests ported and green; negative tests **only in an `unshare -rn` lab or a VM** (L40) → 2; V-04 (host), V-23, V-24 recorded; in a VM built in the v1 layout `check` = 0, `ip rule del … priority 1000` → 3, re-added → 0. Not deployed (D-1). |
| **M2 Netns + daemon** | Workspace split; netns layout (§3, §5.2 M2 parts, §5.4); `scupper boot`; scupperd reconcile loop, repairs, budgets, planner; single-exit failover machine; event log; alert sinks (ntfy, webhook); external heartbeat; exit code 5; basic `scupper install`, basic `scupper deploy --host` (no rollback timer) and config version store + bundle; leak harness in CI with L1-L20; migration to a fresh host. | L1-L20, L41, L43, L44, L46, L50, L52, L53, L55 green in CI; fake-system scenarios green, including the latch property; new gateway serving the Mac with `check` = 0 and rebooted twice with `check` = 0 afterwards and a clean uplink capture from the first packet; host `ip rule flush` → still 0; `ip -n scupper route del default` → 3 then repaired; heartbeat observed at the external service and stopping when scupperd is stopped; old gateway kept as rollback. |
| **M3 Exits** | Two exits; full failover machine (sticky, pin, prefer, optional auto failback); hot standby (after V-09) or cold; `exit list/show/use/auto/test/import`. | L21-L27, L47, L48 green; V-09, V-10, V-25 recorded; cold-standby outage measured against its 30-60 s target; real failover on the gateway by blocking one exit's endpoint: switch ≤ 20 s, event and alert delivered. |
| **M4 DNS + IPv6** | Edge with forwarder; `dns_redirect`, 853 rejects, `nonglobal` sets; dual-stack model, v6 fail-closed path; v6 exit only after V-11. | L28-L34, L42, L45, L49, L54 green; Mac resolves via 10.99.0.1; an opportunistic DoT client falls back to 53 and a strict DoT client fails without sending plaintext DNS; v6 on v4-only exit gets ICMPv6 unreachable; V-11, V-12, V-26 recorded. |
| **M5 API + Mac** | Delivered in M5a (qualified pf enforcement) and M5b (Tunnel API and user agent). | Both submilestones pass; V-06 recorded; CLI works identically via local, API and SSH. |
| **M5a Mac pf** | §14 slices 5a0–5a4: specification first, renderer/verifier, launchd helper and pinned supervised tunnel driver, UAPI/address/route/DNS/MTU lifecycle, `setup/join/leave/status/uninstall/selftest`, durable failure reporting and minimal notification. | Semantic/property/mutation tests, `Platform` fake faults after each privileged step, interrupted setup/refresh/uninstall tests; safe selftest with positive controls; V-05/V-20/V-21 release gates passed per OS build and artifact with pre-NAT VM capture, scripted hardware Wi-Fi/sleep results and measured gap distributions. No recovery bound claimed. |
| **M5b API + Mac agent** | Routine admin via tunnel API/auth, CLI transports and `/metrics`; public SSH becomes an explicit, expiring break-glass switch with state removal on close/expiry (§14); user agent, auto-join, full notifications, enrolment and bundle copies. | L35 and auth tests green; agent failure and network-change matrix (§14); enrolment/bundle recovery verified; transport parity with the switch open for SSH, including high-risk changes/deploy; expiry/close removes admitted SSH states. |
| **M6 Installer + release** | `install` hardening (`--check`, preflight incl. host firewall, idempotence tests); confirm-or-rollback `deploy`, `upgrade`, guard unit; `gateway create --provider digitalocean` with operator-side secret references; distribution (Linux install script, user-CLI Homebrew tap, artefacts for x86_64/aarch64 Linux musl and aarch64 macOS with `SHA256SUMS`; privileged Mac path in §14); timed rebuild rehearsal; VM reboot test; reproducible-build check. | L36-L39, L51 green; V-18, V-27 recorded; second `install` run is a no-op; a broken deploy rolls back by itself, including one that changes a unit file and one whose own check falsely reports 0; `gateway create` + `deploy` + `mac enroll` reach `check` = 0 on a fresh VM (DigitalOcean client also green against the fake API in CI); rebuild ≤ ~10 min in rehearsal; two builds bit-identical. |
| **M6a Unattended provision + upgrade** | Unattended Mac operations after setup. Helper accepts only a release identifier; downloads from fixed GitHub URL over TLS into root staging, verifies itself, activates atomically with durable rollback record; serialized with join/leave/repair (§14). | No caller-staged privileged executables/archives/checksums accepted; interrupted download/activation/reboot and rollback fault tests; verified pre-tunnel enforcement maintained throughout activation when joined; qualification gates remain tied to OS build and artifact. |

### Decisions on scope and guarantees

- **D-1 M1 on the v1 layout: lab only.** M1 is the parity port, built and
  tested in a lab namespace and a VM, and never deployed to a gateway that
  carries traffic. The existing v1 gateway is left unchanged; the first
  deployment is M2 on a freshly built host (§16).
- **D-2 Mac enforcement: pf in R1, re-evaluated for R2.** R1 states the
  qualified-configuration claim of §14: 1 s/5 s check targets, no guaranteed
  maximum detection/recovery duration, stale observations → `Unknown`, and
  unprotected boot before enforcement. V-05 reports gap distributions. R2
  re-evaluates a Network Extension packet tunnel using V-05 and V-20; it
  requires an Apple Developer account.
- **D-3 Command-defined secret backends: in R1**, under the rules of §8
  (never as root, user-owned config only, argv without shell, minimal
  environment).
- **D-4 `gateway create` stays in R1** with the scoped token and the
  authenticated host-key bootstrap of §15.
- **D-5 High-risk changes are local-socket only** (ADR 0029); the Mac CLI
  sends them over SSH automatically.

---

## 20. Verification tasks

Claims this design relies on that must be shown (netns suite, VM or real
hardware) before anything depends on them.

| ID | Claim to verify | How | Milestone |
|---|---|---|---|
| V-01 | A new netns inherits IPv4 `all`/`default` sysctls (`rp_filter`, `ip_forward`) from the host, and scupper's explicit values override them | L18 | M2 |
| V-02 | With `rp_filter=0`, standby probes bound with `SO_BINDTODEVICE` succeed while the netns default route is `unreachable` or points at another exit (IPv4; for IPv6 see V-22), so the gateway leaves FailClosed by itself | L16, L22 | M2 |
| V-03 | Writing `ip_forward` rewrites per-device `forwarding` and `accept_redirects` and nothing else relevant (in particular not `rp_filter`), and re-applying restores every hardening value | L18 + fake-system test | M2 |
| V-04 | Kernel canonicalization through a throwaway namespace yields identical JSON for live and rendered rulesets on Ubuntu 22.04, 24.04 and Debian 12 (`ifname` sets and `iifname`/`oifname` load without the links); stays `Exact` across an nft userspace upgrade without reboot (L41); `canon` aborts when the namespace switch failed | golden + CI matrix | M1 (host table), M2 (netns) |
| V-05 | Effective evaluation of `com.apple/scupper` on each qualified stock configuration and the full §14 fault matrix, including individual/compound failures (policy loss with helper unavailable), failed/hung privileged commands, Private Relay/Network Extensions/Apple services and bridged VM/vmnet/Internet Sharing paths. Check truthful `NotProtected`/stale `Unknown`, repair outcomes and BPF/raw-frame exclusions; measure gaps and missed transients without a maximum bound. | Continuous numbered IPv4/IPv6 canaries and positive controls on all enabled links across every transition; local Apple Virtualization VM guest-NIC capture before NAT via file-handle attachment, already running before guest boot; unchanged production rules; scripted hardware Wi-Fi/sleep; record OS build/artifact hashes and bridge pfil behavior | M5a macOS-helper release gate |
| V-06 | macOS source-address selection with a ULA-only v6 address: how much traffic uses the v6 exit | Mac capture | M4/M5 |
| V-07 | The renderer never emits `iif`/`oif` except for `lo` | property test R-07 | M1 |
| V-08 | The provider drops un-NATed packets from an absent ruleset (informational; I1 does not depend on it) | gateway test with the ruleset removed in a lab namespace | M3 |
| V-09 | The provider account permits two simultaneous WireGuard sessions, both with `10.2.0.2`, and the connection-slot limit (including the migration overlap) | real account | M3 (before hot standby) |
| V-10 | WireGuard handshake cadence on an **idle** hot standby with keepalive 25 s stays below 180 s | real gateway, 24 h | M3 |
| V-11 | Whether the provider configs carry a v6 address and the v6 exit works end to end | real account | M4 |
| V-12 | The forwarder passes the provider's filtered answers unchanged and signed zones resolve through it (no DNSSEC validation in the path) | real gateway | M4 |
| V-13 | Host firewall tools may block client and exit WireGuard UDP; M2 `install --check` uses active ufw status defaults/UDP allows, otherwise the conservative nft jump/goto walker; each warning names its mechanism and install notes cloud rules are not host-visible; exact host-firewall evaluation is M6 | systemd lab: ufw default/allow/default-outgoing-deny controls in both directions, status and raw nft replay; VM for cloud rules | M2 warning, M6 |
| V-14 | `ip netns del` while edge holds the namespace keeps links and routes alive; the held-fd re-mount restores the name without a second namespace | L17 | M2 |
| V-15 | `BindsTo=`/`Requires=` keep edge from starting without the namespace and stop it with the namespace unit | VM | M2 |
| V-16 | Probes inside the namespace work without any host resolver (`/etc/resolv.conf` → 127.0.0.53 unreachable there) | L1 + probe test | M2 |
| V-17 | `redirect to :53` in the `inet` family works for IPv6 queries on the target kernels | L28 | M4 |
| V-18 | A `systemd-run --on-active` transient timer fires after scupperd and edge are killed, and the guard unit performs or re-arms the rollback after a reboot | L38 in a VM | M6 |
| V-19 | Exact `pass-cli` command, output format and minimum version for reading one field of `pass://vault/item/field`; `PROTON_PASS_AGENT_REASON` accepted; not-logged-in exit status and message detectable | `pass-cli --help` and a test vault; parser unit tests on captured output | M6 |
| V-20 | Qualify explicit `keep state (if-bound)` and `no state` semantics; established TCP/UDP across route deletion, policy loss, sleep/wake, child death and utun reuse. Verify pre-tunnel load/read-back → kill states → release/recreate ordering and rejection of previous-generation sockets/name-files; record the remaining death-to-reuse race and any escapes. | Same pre-NAT VM and scripted hardware matrix as V-05, production rules unchanged, OS build and artifact hashes | M5a macOS-helper release gate |
| V-21 | Qualify DHCPv4 acquisition before a lease/gateway on every physical interface, including simultaneous Wi-Fi/Ethernet, renewal and T2 rebinding/network change; bound rules restrict to each lease server, acquiring/rebinding permits inbound UDP 67→68 from any source and outbound broadcast 68→67 on each acquiring interface. Verify `ipconfig getpacket` lease/T1/T2 observations. Establish whether IPConfiguration sends/receives DHCP through BPF: packets pf never sees cannot validate DHCP rules, and successful leasing alone proves nothing about them. Test non-root UDP 68 binding while the system client runs. Verify ND/hop-limit decision, no DHCPv6/global-v6 bypass, LAN-DNS blocking, and endpoint-only UDP/TCP 22 on the selected physical interface with interface-bound states and CLI host-key pinning; demonstrate that any local app can use those destination exceptions. M5b adds SSH switch expiry/close and admitted-state removal. | Same pre-NAT VM and scripted hardware matrix as V-05, production rules unchanged, OS build and artifact hashes; record all destination/address/port and BPF exclusions | M5a macOS-helper release gate; M5b switch qualification |
| V-22 | An IPv6 socket bound with `SO_BINDTODEVICE` to a standby gets no route while the netns v6 default is `unreachable` or via another exit (expected; standby probes are IPv4 only) | L16 variant | M2 |
| V-23 | `nftables.service` on the target distributions runs `nft flush ruleset` on stop; whether package upgrades restart it; whether a drop-in clearing `ExecStop=` prevents the flush | VM; read-only `systemctl cat nftables` on a v1 gateway | M1 |
| V-24 | Whether systemd-networkd with `ManageForeignRoutes=yes` deletes routes in table 51820 on an unmanaged link | VM | M1 |
| V-25 | `nf_conntrack_tcp_loose` is per network namespace on the target kernels, and with 0 a flushed mid-stream TCP flow is invalid and reset by the forward rule | L47 | M3 |
| V-26 | `TemporaryFileSystem=/run` with `BindPaths=` of a socket works together with `NetworkNamespacePath=` on systemd 249+ and hides resolved and D-Bus from edge | L45 | M4 |
| V-27 | DigitalOcean custom token scopes sufficient to create without delete (exact names); cloud-init on Ubuntu 24.04 accepts injected SSH host keys | fake API + one real run | M6 |
| V-28 | `Upholds=` restarts edge after a `scupper-net` restart; scupperd's inode check restarts edge after a namespace rebuild | VM | M2 |

---

## 21. ADR index

| ADR | Title |
|---|---|
| [0001](adr/0001-dedicated-netns-data-plane.md) | Dedicated network namespace for the data plane, after a pure parity milestone |
| [0002](adr/0002-no-wg-quick-on-gateway.md) | No wg-quick on the gateway |
| [0003](adr/0003-exec-over-netlink.md) | Exec system tools instead of netlink crates |
| [0004](adr/0004-process-model.md) | Process model: boot unit, synchronous root daemon, unprivileged edge in the namespace |
| [0005](adr/0005-built-in-dns-forwarder.md) | Built-in DNS forwarder |
| [0006](adr/0006-block-dot.md) | Block DNS over TLS instead of intercepting it |
| [0007](adr/0007-api-auth.md) | API authentication: WireGuard identity plus device token, plain HTTP |
| [0008](adr/0008-no-ssh-in-tunnel.md) | No SSH inside the tunnel; break-glass SSH to the public address |
| [0009](adr/0009-exit-code-5.md) | Exit code 5: protected but unsupervised |
| [0010](adr/0010-sticky-failover.md) | Sticky failover by default |
| [0011](adr/0011-hot-standby.md) | Hot standby with two exits |
| [0012](adr/0012-config-version-store.md) | The config version store is the source of truth |
| [0013](adr/0013-exact-ruleset-comparison.md) | Exact ruleset comparison by kernel canonicalization |
| [0014](adr/0014-migration-by-fresh-host.md) | Migration by building a fresh host |
| [0015](adr/0015-parity-first.md) | Milestone 1 is a pure v1 parity port |
| [0016](adr/0016-netns-routing-and-gate.md) | Single default route in the namespace; forwarding as the emergency gate |
| [0017](adr/0017-host-namespace-untouched.md) | scupper owns the namespace and nothing in the host |
| [0018](adr/0018-alerts-via-uplink.md) | Alerts and heartbeat leave via the host uplink |
| [0019](adr/0019-jsonl-event-log.md) | JSON Lines event log |
| [0020](adr/0020-probes-resolve-through-exit.md) | Probes resolve names through the exit they test |
| [0021](adr/0021-mac-wg-quick-pf.md) | Mac: wg-quick, pf sub-anchor, fingerprint-based auto-join (amended by 0033, 0034) |
| [0022](adr/0022-polling-reconcile.md) | Level-triggered polling reconcile loop |
| [0023](adr/0023-secret-refs.md) | Secret references: gateway files by name, operator secrets resolved just in time |
| [0024](adr/0024-ha-options-deferred.md) | High availability options, deferred |
| [0025](adr/0025-rebuild-and-heartbeat.md) | Fast rebuild from a config bundle and an external heartbeat |
| [0026](adr/0026-confirm-or-rollback-deploys.md) | Confirm-or-rollback deploys |
| [0027](adr/0027-cloud-provisioning-from-mac.md) | Gateway creation from the Mac with a client-only cloud token |
| [0028](adr/0028-single-writer-and-deploy-transactions.md) | One writer lock; deploys as serialized transactions |
| [0029](adr/0029-risk-classified-mutations.md) | Risk-classified mutations: high-risk changes only over the local socket |
| [0030](adr/0030-mac-root-helper.md) | Mac: a minimal root helper with root-owned tools, a user agent for the rest |
| [0031](adr/0031-quarantine-latch.md) | Persisted quarantine latch after an exhausted repair budget |
| [0032](adr/0032-post-nat-uplink-filter.md) | Drop exit-sourced uplink packets after NAT |
| [0033](adr/0033-mac-own-tunnel-driver.md) | Mac: scupper drives its own pinned wireguard-go, without wg-quick or Homebrew |
| [0034](adr/0034-darwin-ffi-boundary.md) | Darwin FFI confined to a typed, owned scupper-darwin boundary |

### M2-2t1 implementation deviations

M2 retains exactly one configured exit and one nonempty policy entry.
`exit import` adds an exit when none is present or replaces the sole exit in
one version; confirmation names both the old and new exits. Pin/prefer of a
replaced ID falls back to Auto through a compare-and-set daemon operation after
successful publication when the ID changes. Under the writer lock, the reset
changes only Pin/Prefer of that replaced ID; Disconnected and other selections
remain untouched. Confirmation announces the reset and its event names the actor
and ResetSelection action. Unchanged IDs retain their selection. Replacement
reuses the existing exit interface, reconfiguring its key, peers and addresses
in place. `exit remove` is refused in M2 and points to import for replacement.
Duplicate private and peer public keys are checked against other configured
exits in head, excluding the exit being replaced.

Provider IPv6 Address, DNS and `::/0` settings are accepted and dropped with
an explicit notice: "IPv6 not used: client IPv6 fails closed". IPv4 settings
still pass the current schema; unsupported keepalives are refused.
Provider preshared keys use an optional `preshared_key_ref` in each exit,
resolved from a separate 0600 `wg/exit-<id>-v<N>-psk` secret file and supplied to
`wg set` through stdin. Import uses `wg pubkey` through stdin because the
existing cryptographic dependency has no public API for importing an
existing X25519 private key. Confirmation shows its base64 public key,
abbreviated as `k3Vq…9fQ=`; `--verbose` shows the full public key.

Imports use generation-unique `exit-<id>-v<N>` private key references, with N
the version being committed. IDs are limited to 32 bytes so even a u64 version
and the optional `-psk` suffix fit the 63-byte reference grammar. Import sweeps
only names referenced as exit private or preshared keys in stored history,
plus recognizable crashed-import generations at or below head and older temporary writes.
Generations above head are retained because a timed-out commit may still publish.
An existing next-generation file is shown as unreferenced and refused unless the
operator explicitly confirms recovery with `--yes`; referenced files are always refused.
Every key referenced by any version in `applied_version..=head` is retained;
after applied advances, a later import sweep collects obsolete exit keys.
Missing state conservatively retains all history. Other names, including staged
client identities, are never collected. Every sweep candidate is checked before
any deletion; unsafe entries are named with instructions for fixing them.
Stale temporary key files older than the current import run are swept under
the writer lock. Config load, rollback and daemon commit resolve every secret
before publication; apply and apply dry-run resolve the same target boot inputs
before any state or kernel mutation. Pin/Prefer of an exit absent from the target
is refused by name with guidance to run `scupper connect`. Missing identity or
exit keys refuse apply; missing alert or heartbeat URL secrets produce warnings.
Storage and render failures retain their persistence/internal error kinds.
Imports are serialized across key installation and socket commit so one
import cannot collect another's unpublished keys. Install must never adopt
unreferenced keys. The library's `provider::import_initial` accepts a public site
skeleton with an empty exit list and an empty store, uses the same provider parser
and exit construction as replacement, writes keys, and commits the initial version
and render. It is available for the next install step; no install command is added.

Gateway exit mutations use the local control socket when scupperd is
available, with the existing local writer path only when the supervisor
lease proves no daemon owns the gateway. A definite failed commit removes
new keys; an unknown socket outcome or a failure after head publication
retains keys to avoid invalidating a committed version. Bundles contain
only committed history; interrupted versions above head are not exported.

Notification policy clarification (D21): Unprotected and quarantine are exposure-class
Critical incidents. A never-delivered incident that resolves produces a durable
“resolved while undelivered” summary carrying its first audit sequence as incident
id, duration and occurrence count, including resolution during the restart hold.
Its delivery obligation remains queued until acknowledgment, across further
restarts and subsequent incidents. Keep at most one owed summary per exposure
key: retain the first incident ID, add incident and occurrence counts, retain the
maximum duration and latest resolution timestamp, and keep the fixed 64-entry /
128 KiB journal limits. A new active incident retains its own pending firing slot
beside the owed summary. Availability (FailClosed) keeps the existing
policy: an unattempted historical firing resolved during the observation hold may
be dropped, avoiding unmatched availability recoveries.

Boot attachment contract (D9): successful `scupper boot` while the matching
supervisor is attached means **supervisor attached**, not health. Use `scupper
check` for current protection. A deploy restart of that boot unit may be idempotent;
new boot-only logic runs on the next rebuild or reboot.

Historical key policy (D5): retired exit keys continue to be deleted outside
`applied_version..=head`. Configuration history labels versions whose exit keys
are gone `not restorable (key destroyed)`; apply refuses before mutation with the
same explanation. Public history is retained; rollback cannot recreate destroyed
private keys.


Control protocol compatibility (shared decoder): the shared Mac CLI/droplet decoder
rejects unknown fields. A current CLI accepts an older Connect reply without
`report` (shown as an unavailable/null verdict), and the old string exit decodes
as `Some(exit)`. An older CLI cannot accept the new Connect `report` or a null
exit, and cannot accept Status with a non-null `session_reason`; upgrade the CLI
before or together with the droplet. Unknown fields remain rejected rather than
silently discarding diagnoses. The round-9b protocol test pins this compatibility
boundary.

The obsolete heartbeat session-grace record is no longer read or durably
rewritten. Heartbeat eligibility uses monotonic cadence and freshness gates;
wall-clock seconds do not suppress fresh results. `checkpoint_before_shutdown` and the kernel's
`checkpoint_client_activity` remain optional diagnostic hooks for embedders/tests;
production shutdown uses the quiesced clean-stop sample instead. The lab's nft
preflight deliberately treats syntax errors as hard failures: no current mutation
row expects nft failure, and a future negative case needs an explicit bypass.
Actual nft syntax validation requires the privileged lab.
