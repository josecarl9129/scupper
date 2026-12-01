use super::*;

fn configured() -> FakePlatform {
    let mut p = FakePlatform::new().unwrap();
    p.child_path = "/qualified/wireguard-go".into();
    p.executables
        .insert(p.child_path.clone(), ExeId { dev: 8, ino: 99 });
    p.image_uuids.insert(p.child_path.clone(), Some([9; 16]));
    p
}

#[test]
fn r8b_child_path_spawn_pin_and_sweep_agree() {
    let mut e = fresh();
    let p = configured();
    e.platform.child_path = p.child_path;
    e.platform.executables = p.executables;
    e.platform.image_uuids = p.image_uuids;
    e.platform.child_path_trace.clear();
    e.submit(Request {
        id: 1,
        kind: RequestKind::Join,
    })
    .unwrap();
    drive(&mut e, 400);
    assert!(matches!(e.status().enforcement, Verdict::Protected(_)));
    assert!(e.confirm_sweep());
    for operation in ["pin", "spawn", "stat"] {
        assert!(
            e.platform
                .child_path_trace
                .iter()
                .any(|(op, path)| *op == operation && path == &e.platform.child_path),
            "{operation}"
        );
    }
    assert!(
        !e.platform
            .child_path_trace
            .iter()
            .any(|(_, path)| path == Path::new(CHILD_PATH))
    );
}

#[test]
fn r8b_configured_orphan_owned_but_old_default_is_ambiguous() {
    for old in [false, true] {
        let mut p = configured();
        let mut orphan = p.procs[&p.helper.pid].clone();
        orphan.pid = 200;
        orphan.pgid = 200;
        orphan.ppid = 1;
        orphan.start.seconds = 50;
        orphan.name = Some("wireguard-go".into());
        orphan.path = Some(if old {
            CHILD_PATH.into()
        } else {
            p.child_path.clone()
        });
        orphan.exe = None;
        orphan.image = None;
        p.procs.insert(200, orphan);
        let mut snapshot = Snapshot::initial(Some(501), p.boot.clone());
        snapshot.endpoint = Some(execute::endpoint(&p.install.config.inputs));
        let bytes = snapshot::encode(1, &snapshot).unwrap();
        for copy in [Copy::A, Copy::B] {
            p.create_copy(copy, &bytes, Deadline(105));
        }
        let mut e = Engine::start(p).unwrap();
        elapse(&mut e, 2);
        if old {
            assert_ne!(e.start_fence, StartFence::Closed);
            assert!(e.platform.procs.contains_key(&200));
            assert!(!e.confirm_sweep());
            assert!(e.platform.procs.contains_key(&200));
            assert!(e.platform.signals.iter().all(|(pid, _)| *pid != 200));
        } else {
            assert_eq!(e.start_fence, StartFence::Closed);
            assert!(!e.platform.procs.contains_key(&200));
            // Later sweeps also own the configured pathname.
            let mut orphan = e.platform.procs[&e.platform.helper.pid].clone();
            orphan.pid = 201;
            orphan.path = Some(e.platform.child_path.clone());
            e.platform.procs.insert(201, orphan);
            assert!(e.confirm_sweep());
            assert!(
                e.platform
                    .procs
                    .get(&201)
                    .is_none_or(|p| p.state == ProcState::Zombie)
            );
        }
    }
}

#[test]
fn r8b_child_pin_failures_are_status_only_and_keep_pre_tunnel() {
    for failure in 0..3 {
        let mut e = fresh();
        e.platform.method_trace = Some(std::cell::RefCell::new(vec![]));
        match failure {
            0 => {
                e.platform.executables.remove(Path::new(CHILD_PATH));
            }
            1 => {
                e.platform.child_pin_error = Some(SysError::Failed("pinned executable unreadable"));
            }
            _ => {
                e.platform.child_pin_error =
                    Some(SysError::Failed("native: pin digest/identity mismatch"));
            }
        }
        e.submit(Request {
            id: 1,
            kind: RequestKind::Join,
        })
        .unwrap();
        drive(&mut e, 200);
        assert_eq!(
            e.machine.durable().last_error,
            Some(Reason::PinnedChildUnavailable)
        );
        assert!(matches!(
            e.status().enforcement,
            Verdict::NotProtected(Reason::PinnedChildUnavailable)
        ));
        assert!(!e.platform.calls.contains(&Call::Spawn));
        assert!(
            !e.platform
                .method_trace
                .as_ref()
                .unwrap()
                .borrow()
                .contains(&"spawn")
        );
        assert_eq!(
            e.machine.pre_tunnel_policy(),
            Kind::Installed(Form::PreTunnel)
        );
        assert_eq!(
            e.platform.anchor.as_deref(),
            Some(policy::render_pre_tunnel(&e.inputs().unwrap()).as_str())
        );
        let record = snapshot::ReasonRecord::try_from(&Reason::PinnedChildUnavailable).unwrap();
        assert_eq!(record.kind, 12);
        assert_eq!(
            e.snapshot.machine.to_core().unwrap().last_error,
            Some(Reason::PinnedChildUnavailable)
        );
    }
}

#[test]
fn r8b_all_obligations_share_bounded_unknown_retry_times() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.platform.firewall_qualification = None;
    e.emergency_loaded = false;
    e.platform.flush_times.clear();
    let start = e.platform.now();
    for second in 0..=120 {
        // Independent emergency, guard, anonymous pre-enable and ordinary
        // lifecycle callers all raise/retry in the same simulated slice.
        e.in_emergency_step = false;
        assert!(e.load_emergency().is_err());
        e.in_emergency_step = true;
        e.attempt_stateless_containment();
        assert!(e.prepare_anonymous_enable().is_err());
        assert!(e.execute(Step::FlushStates).is_err());
        assert!(e.state_flush_pending);
        assert!(!matches!(e.status().enforcement, Verdict::Protected(_)));
        if second < 120 {
            for _ in 0..20 {
                e.platform.tick();
            }
        }
    }
    let times: Vec<_> = e.platform.flush_times.iter().map(|at| at - start).collect();
    assert_eq!(times, [0, 1, 3, 7, 15, 31, 61, 91]);
    assert!(times.len() <= 9);
}

#[test]
fn r8b_suppressed_ticks_do_not_discharge_and_success_resets() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.platform.flush_times.clear();
    e.reset_emergency_flush();
    // Reach the cap, always testing the inclusive deadline.
    for delay in [1, 2, 4, 8, 16, 30] {
        let started = e.platform.now();
        assert_eq!(e.flush_pending_states(), Err(SysError::Unknown));
        assert_eq!(e.emergency_next_flush, started + delay);
        while e.platform.now() < e.emergency_next_flush {
            e.platform.tick();
        }
    }
    assert!(e.flush_pending_states().is_err());
    let before = e.platform.flush_times.len();
    let deadline = e.emergency_next_flush;
    for _ in 0..100 {
        e.platform.tick();
        e.reset_emergency_frame();
        e.reset_emergency_flush();
        assert!(e.flush_pending_states().is_err());
        assert!(e.state_flush_pending);
        assert_eq!(e.emergency_next_flush, deadline);
        assert!(!matches!(e.status().enforcement, Verdict::Protected(_)));
        assert!(!matches!(
            e.collect_verdict(Form::Joined).unwrap(),
            Event::Observed {
                verdict: Verdict::Protected(_),
                ..
            }
        ));
    }
    assert_eq!(e.platform.flush_times.len(), before);
    // A late tick performs one attempt, without catching up missed deadlines.
    while e.platform.now() < deadline + 100 {
        e.platform.tick();
    }
    assert!(e.flush_pending_states().is_err());
    assert_eq!(e.platform.flush_times.len(), before + 1);
    assert_eq!(e.emergency_next_flush, e.platform.now() + 30);
    e.platform.firewall_unverifiable = false;
    while e.platform.now() < e.emergency_next_flush {
        e.platform.tick();
    }
    e.flush_pending_states().unwrap();
    assert!(!e.state_flush_pending);
    assert_eq!(e.emergency_flush_delay, 1);
    e.reset_emergency_flush();
    assert!(e.state_flush_pending);
    assert_eq!(e.emergency_next_flush, e.platform.now());
}

#[test]
fn r8b_confirmed_guard_reload_resets_but_unknown_does_not() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.in_emergency_step = true;
    e.emergency_last_load_at = None;
    e.emergency_guard_next_reload = 0;
    e.reset_emergency_flush();
    e.emergency_flush_delay = 30;
    assert!(e.flush_pending_states().is_err());
    let deadline = e.emergency_next_flush;
    for _ in 0..20 {
        e.platform.tick();
    }
    e.attempt_stateless_containment();
    assert_eq!(e.emergency_next_flush, deadline);
    assert_eq!(e.emergency_flush_delay, 30);
    // Confirmed reload must override the old deadline. Its failed flush then
    // schedules the first retry one second from that attempt's start.
    e.platform.firewall_unverifiable = false;
    e.platform
        .inject(Call::Flush, 1, Fault::ToolFail { effect: false });
    for _ in 0..20 {
        e.platform.tick();
    }
    let now = e.platform.now();
    e.attempt_stateless_containment();
    assert_eq!(e.emergency_next_flush, now + 1);
    assert_eq!(e.emergency_flush_delay, 2);
    assert!(e.state_flush_pending);
}

#[test]
fn r8b_restart_and_lockless_handoff_re_raise_over_surviving_system() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.reset_emergency_flush();
    assert!(e.flush_pending_states().is_err());
    let mut p = e.platform;
    p.crash();
    p.restart();
    p.flush_times.clear();
    p.inject_persistent(Call::AcquireInstanceLock, Fault::LockUnknown);
    let mut restarted = Engine::start(p).unwrap();
    assert!(restarted.lockless.is_some());
    // Fresh engine, same surviving firewall/storage, no persisted retry delay.
    assert!(restarted.state_flush_pending);
    assert_ne!(restarted.platform.flush_times, [] as [u64; 0]);
    assert!(!matches!(
        restarted.status().enforcement,
        Verdict::Protected(_)
    ));
    let next = restarted.emergency_next_flush;
    restarted.platform.clear_faults();
    elapse(&mut restarted, 1);
    assert!(restarted.state_flush_pending);
    assert!(!matches!(
        restarted.status().enforcement,
        Verdict::Protected(_)
    ));
    assert!(restarted.emergency_next_flush >= next);
}

#[test]
fn r8b_pending_survives_repairs_and_otherwise_healthy_observations() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.reset_emergency_flush();
    assert!(e.flush_pending_states().is_err());
    // The healthy cached core proof cannot escape through status or collection.
    assert!(matches!(
        e.machine.enforcement_at(&Clock(e.platform.now())),
        Verdict::Protected(_)
    ));
    for _ in 0..3 {
        assert!(!matches!(e.status().enforcement, Verdict::Protected(_)));
        assert!(!e.status().blocking_verified);
        assert!(!e.status().emergency_blocking_verified);
        assert!(!matches!(
            e.collect_verdict(Form::Joined).unwrap(),
            Event::Observed {
                verdict: Verdict::Protected(_),
                ..
            }
        ));
        e.execute(Step::ReplaceAnchor(Form::Joined)).unwrap_err();
        assert!(e.state_flush_pending);
    }
    // An identical successful repair retains the schedule and cannot discharge debt.
    e.platform.firewall_unverifiable = false;
    e.execute(Step::ReplaceAnchor(Form::Joined)).unwrap();
    assert!(e.state_flush_pending);
    while e.platform.now() < e.emergency_next_flush {
        e.platform.tick();
    }
    e.platform
        .inject(Call::Flush, 1, Fault::ToolFail { effect: true });
    assert!(e.execute(Step::FlushStates).is_err());
    assert!(e.state_flush_pending, "an applied Err is still unresolved");
    assert!(!matches!(e.status().enforcement, Verdict::Protected(_)));
    while e.platform.now() < e.emergency_next_flush {
        e.platform.tick();
    }
    let (event, _, _) = e.execute(Step::FlushStates).unwrap();
    assert!(matches!(event, Event::StatesClean { .. }));
    assert!(!e.state_flush_pending);
}

#[test]
fn r8b_flush_retry_interval_is_measured_from_attempt_start() {
    let mut e = joined();
    e.reset_emergency_flush();
    e.platform.inject(
        Call::Flush,
        1,
        Fault::ToolHang {
            reaped: true,
            effect: true,
        },
    );
    let started = e.platform.now();
    assert!(e.flush_pending_states().is_err());
    assert!(e.platform.now() > started + 1);
    assert_eq!(e.emergency_next_flush, started + 1);
    assert!(e.state_flush_pending);
}

#[test]
fn r8b_normal_healthy_ticks_retry_existing_debt_at_its_deadline() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.platform.flush_times.clear();
    e.reset_emergency_flush();
    assert!(e.flush_pending_states().is_err());
    let start = e.platform.now();
    while e.platform.now() < start + 1 {
        e.run_until_quiescent(1);
        assert!(e.state_flush_pending);
        assert!(!matches!(e.status().enforcement, Verdict::Protected(_)));
        e.platform.tick();
    }
    e.platform.firewall_unverifiable = false;
    e.run_until_quiescent(1);
    assert!(!e.state_flush_pending);
    assert_eq!(e.platform.flush_times, [start, start + 1]);
}

#[test]
fn r8b_observed_policy_change_resets_once_despite_unknown_loads() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.in_emergency_step = true;
    e.reset_emergency_flush();
    e.emergency_flush_delay = 30;
    assert!(e.flush_pending_states().is_err());
    // A fresh positive absence is a confirmed installation change.
    e.platform.anchor = None;
    e.attempt_stateless_containment();
    let deadline = e.emergency_next_flush;
    assert_eq!(deadline, e.platform.now() + 1);
    for _ in 0..20 {
        e.platform.tick();
    }
    e.attempt_stateless_containment();
    // Same absent observation and another Unknown load retain the next delay.
    assert_eq!(e.emergency_next_flush, deadline + 2);
    assert_eq!(e.emergency_flush_delay, 4);
    assert!(e.state_flush_pending);
}

#[test]
fn r8b_unknown_reloads_of_previously_confirmed_policy_keep_retrying_flush() {
    let mut e = reboot_before_emergency();
    e.load_emergency().unwrap();
    assert!(e.emergency_loaded);
    e.platform.firewall_unverifiable = true;
    e.platform.anchor = Some("pass all\n".into());
    e.platform.flush_times.clear();
    let start = e.platform.now();
    for second in 0..=120 {
        assert!(e.load_emergency().is_err());
        assert!(e.state_flush_pending);
        if second < 120 {
            for _ in 0..20 {
                e.platform.tick();
            }
        }
    }
    let times: Vec<_> = e.platform.flush_times.iter().map(|at| at - start).collect();
    assert_eq!(times, [0, 1, 3, 7, 15, 31, 61, 91]);
}

#[test]
fn r8b_suppressed_dispatch_does_not_publish_a_completion_or_change_verdict() {
    let mut e = joined();
    e.platform.firewall_unverifiable = true;
    e.reset_emergency_flush();
    assert!(e.flush_pending_states().is_err());
    let since = e.platform.now();
    e.apply(Event::InvalidateObservations { since });
    let verdict = e.machine.enforcement_at(&Clock(since));
    let plan = e.machine.plan().to_vec();
    let calls = e.platform.flush_times.len();
    for _ in 0..100 {
        assert!(e.tool_blocked(Step::FlushStates));
        e.dispatch(Step::FlushStates);
        assert!(e.state_flush_pending);
        assert!(e.in_flight.is_none());
        assert!(e.queue.is_empty());
        assert_eq!(e.machine.plan(), plan);
        assert_eq!(e.machine.enforcement_at(&Clock(since)), verdict);
    }
    assert_eq!(e.platform.flush_times.len(), calls);
}

#[test]
fn r8b_observation_gap_requires_a_successful_flush_started_after_the_gap() {
    let mut e = reboot_before_emergency();
    e.enter_stuck();
    assert_emergency(&mut e);
    let previous = e.emergency_proof.as_ref().unwrap().states_clean_at();
    elapse(&mut e, 1);
    let gap = e.platform.now();
    e.platform.inject_persistent(Call::Collect, Fault::ReadFail);
    e.platform
        .inject_persistent(Call::Flush, Fault::ToolFail { effect: true });
    elapse(&mut e, 20);
    assert!(!e.status().emergency_blocking_verified);
    assert!(e.state_flush_pending);
    assert!(e.emergency_proof.is_none());
    assert!(e.platform.flush_times.iter().any(|at| *at >= gap));
    // Restored observations cannot reuse the clean evidence from before the gap,
    // including when a failed flush took effect.
    e.platform.clear_faults();
    e.platform
        .inject_persistent(Call::Flush, Fault::ToolFail { effect: true });
    elapse(&mut e, 10);
    assert!(e.state_flush_pending);
    assert!(!e.status().emergency_blocking_verified);
    assert!(e.emergency_proof.is_none());
    let flushes = e.platform.flush_times.len();
    e.platform.clear_faults();
    while e.platform.now() < e.emergency_next_flush {
        e.run_until_quiescent(1);
        assert!(!e.status().emergency_blocking_verified);
        e.platform.tick();
    }
    elapse(&mut e, 1);
    assert!(e.platform.flush_times.len() > flushes);
    assert_emergency(&mut e);
    assert!(e.emergency_proof.as_ref().unwrap().states_clean_at() >= gap);
    assert!(e.emergency_proof.as_ref().unwrap().states_clean_at() > previous);
}

#[test]
fn r8b_identical_successful_guard_reloads_preserve_flush_backoff() {
    let mut e = joined();
    e.platform.anchor_readback = Some("unparseable output".into());
    e.platform
        .inject_persistent(Call::Flush, Fault::ToolFail { effect: false });
    e.in_emergency_step = true;
    e.emergency_last_load_at = None;
    e.emergency_guard_next_reload = 0;
    e.reset_emergency_flush();
    e.platform.flush_times.clear();
    e.platform.calls.clear();
    let start = e.platform.now();
    for second in 0..=120 {
        e.attempt_stateless_containment();
        assert!(e.state_flush_pending);
        if second < 120 {
            for _ in 0..20 {
                e.platform.tick();
            }
        }
    }
    assert_eq!(
        e.platform
            .calls
            .iter()
            .filter(|c| **c == Call::LoadAnchor)
            .count(),
        121
    );
    let times: Vec<_> = e.platform.flush_times.iter().map(|at| at - start).collect();
    assert_eq!(times, [0, 1, 3, 7, 15, 31, 61, 91]);
}

#[test]
fn r8b_only_normalized_readback_changes_reset_backoff() {
    let mut e = joined();
    // Real pfctl readback is different from renderer source. Establish it once;
    // identical loads and whitespace-only readback differences cannot reset debt.
    let normalized = parse::pf_rules(e.platform.anchor.as_ref().unwrap())
        .unwrap()
        .normalized()
        .to_owned();
    e.observe_flush_policy(Some(&normalized));
    e.platform.firewall_unverifiable = true;
    e.reset_emergency_flush();
    e.emergency_flush_delay = 30;
    assert!(e.flush_pending_states().is_err());
    let next = e.emergency_next_flush;
    e.platform.firewall_unverifiable = false;
    e.execute(Step::ReplaceAnchor(Form::Joined)).unwrap();
    assert_eq!(e.emergency_next_flush, next);
    e.observe_flush_policy(Some(&format!("  {}\n", normalized.replace('\n', "\n  "))));
    assert_eq!(e.emergency_next_flush, next);
    e.observe_flush_policy(Some("pass all\n"));
    assert_eq!(e.emergency_next_flush, e.platform.now());
    assert_eq!(e.emergency_flush_delay, 1);
}

#[test]
fn r8b_locked_restart_raises_fresh_flush_debt() {
    let mut p = joined().into_platform();
    p.crash();
    p.restart();
    p.inject_persistent(Call::Flush, Fault::ToolFail { effect: false });
    let mut e = Engine::start(p).unwrap();
    drive(&mut e, 100);
    assert!(e.lockless.is_none());
    assert!(e.state_flush_pending);
    assert!(!e.status().blocking_verified);
    assert!(!matches!(e.status().enforcement, Verdict::Protected(_)));
}

#[test]
fn r8b_child_pin_timeout_and_unknown_keep_generic_causes() {
    for error in [
        SysError::TimedOut,
        SysError::Unknown,
        SysError::Failed("transient I/O"),
    ] {
        let mut e = fresh();
        e.platform.child_pin_error = Some(error.clone());
        assert_eq!(
            e.platform.check_tools(Deadline(u64::MAX)),
            Err(error.clone())
        );
        assert_eq!(
            e.platform.spawn(
                TunnelGeneration::new(1).unwrap(),
                execute::CHILD_SPAWN_ATTRIBUTES,
                Deadline(u64::MAX)
            ),
            Err(error)
        );
        e.submit(Request {
            id: 1,
            kind: RequestKind::Join,
        })
        .unwrap();
        drive(&mut e, 100);
        assert_ne!(
            e.machine.durable().last_error,
            Some(Reason::PinnedChildUnavailable)
        );
    }
}

#[test]
fn r8b_start_child_image_lookup_timeout_keeps_generic_cause() {
    for (fault, expected) in [
        (
            Fault::ReadFail,
            SysError::Failed("injected observation failure"),
        ),
        (
            Fault::ToolHang {
                reaped: true,
                effect: false,
            },
            SysError::TimedOut,
        ),
    ] {
        let mut e = joined();
        e.child = None;
        e.platform
            .procs
            .retain(|_, p| p.name.as_deref() != Some("wireguard-go"));
        // The start fence reads image identities first. Inject at the following
        // image lookup, so the assertion covers StartChild's own error mapping.
        e.platform.calls.clear();
        assert!(e.confirm_sweep());
        let fence_reads = e
            .platform
            .calls
            .iter()
            .filter(|call| **call == Call::ImageUuid)
            .count();
        e.platform.inject(Call::ImageUuid, fence_reads + 1, fault);
        let error = e.execute(Step::StartChild).unwrap_err();
        assert_eq!(error, expected);
    }
}

#[test]
fn r8b_custom_pin_fence_limits_ambiguity_to_old_default_or_pathless_name() {
    for (path, blocked) in [
        (Some(CHILD_PATH), true),
        (None, true),
        (Some("/opt/homebrew/bin/wireguard-go"), false),
    ] {
        let mut p = configured();
        let mut proc = p.procs[&p.helper.pid].clone();
        proc.pid = 200;
        proc.pgid = 200;
        proc.ppid = 1;
        proc.start.seconds = 50;
        proc.path = path.map(Into::into);
        proc.name = Some("wireguard-go".into());
        proc.exe = None;
        proc.image = None;
        p.procs.insert(200, proc);
        let mut snapshot = Snapshot::initial(Some(501), p.boot.clone());
        snapshot.endpoint = Some(execute::endpoint(&p.install.config.inputs));
        let bytes = snapshot::encode(1, &snapshot).unwrap();
        for copy in [Copy::A, Copy::B] {
            p.create_copy(copy, &bytes, Deadline(105));
        }
        let mut e = Engine::start(p).unwrap();
        elapse(&mut e, 2);
        assert_eq!(e.start_fence != StartFence::Closed, blocked, "{path:?}");
        assert!(e.platform.signals.iter().all(|(pid, _)| *pid != 200));
    }
}

#[test]
fn r8b_unverifiable_faults_share_failed_flush_cadence() {
    for fault in 0..3 {
        let mut e = reboot_before_emergency();
        match fault {
            0 => e.platform.firewall_qualification = None,
            1 => e.platform.anchor_readback = Some("unparseable output".into()),
            _ => e.platform.inject_persistent(Call::Collect, Fault::ReadFail),
        }
        e.platform
            .inject_persistent(Call::Flush, Fault::ToolFail { effect: false });
        e.platform.flush_times.clear();
        let start = e.platform.now();
        e.enter_stuck();
        elapse(&mut e, 120);
        let times: Vec<_> = e.platform.flush_times.iter().map(|at| at - start).collect();
        assert_eq!(times, [0, 1, 3, 7, 15, 31, 61, 91], "fault {fault}");
        assert!(!e.status().emergency_blocking_verified);
    }
}

#[test]
fn r8b_invalidation_expiry_and_guard_loss_each_raise_debt() {
    for loss in 0..3 {
        let mut e = reboot_before_emergency();
        e.enter_stuck();
        assert_emergency(&mut e);
        e.platform
            .inject_persistent(Call::Flush, Fault::ToolFail { effect: false });
        match loss {
            0 => {
                let since = e.platform.now();
                e.invalidate_blocking(&Event::InvalidateObservations { since });
            }
            1 => {
                e.next_full = u64::MAX;
                for _ in 0..(e.timings.max_age + 1) * 20 {
                    e.platform.tick();
                }
                e.run_emergency();
            }
            _ => {
                e.in_emergency_step = true;
                e.platform.anchor = Some("pass all\n".into());
                e.attempt_stateless_containment();
            }
        }
        assert!(e.state_flush_pending, "loss {loss}");
        assert!(e.emergency_proof.is_none(), "loss {loss}");
        assert!(!e.status().emergency_blocking_verified, "loss {loss}");
        assert!(e.status().emergency_expires_at.is_none(), "loss {loss}");
    }
}

#[test]
fn r8b_fresh_ordinary_load_debt_is_attempted_before_core_backoff_ends() {
    let mut e = joined();
    e.apply(Event::Repair(verify::Action::Rejoin));
    e.platform
        .inject_persistent(Call::LoadAnchor, Fault::ToolFail { effect: false });
    before_pending(&mut e, Step::LoadPreTunnel);
    e.platform.flush_times.clear();
    // Load fails, but even fresh debt receives an attempt without waiting for
    // the reducer to reach its own FlushStates step.
    drive(&mut e, 100);
    assert_ne!(e.platform.flush_times, [] as [u64; 0]);
}

#[test]
fn r8b_cached_join_proof_cannot_finish_requests_with_pending_debt() {
    let mut e = joined();
    let mut requests = e.snapshot.requests.to_vec();
    requests[0].kind = snapshot::RequestKind::Join;
    e.snapshot.requests = requests.try_into().unwrap();
    e.reset_emergency_flush();
    let event = Event::PfEnabledObserved {
        context: e.machine.context(),
    };
    e.apply(event);
    assert_eq!(e.snapshot.requests[0].kind, snapshot::RequestKind::Join);
    assert!(!e.request_completed(1));
    assert!(e.status().blocking_expires_at.is_none());
}

#[test]
fn r8b_unverifiable_guard_keeps_refreshing_after_successful_flushes() {
    let mut e = joined();
    e.platform.anchor_readback = Some("unparseable output".into());
    e.in_emergency_step = true;
    e.emergency_last_load_at = None;
    e.emergency_guard_next_reload = 0;
    e.reset_emergency_flush();
    e.platform.flush_times.clear();
    let start = e.platform.now();
    for second in 0..=120 {
        e.attempt_stateless_containment();
        assert!(!e.status().emergency_blocking_verified);
        if second < 120 {
            for _ in 0..20 {
                e.platform.tick();
            }
        }
    }
    let times: Vec<_> = e.platform.flush_times.iter().map(|at| at - start).collect();
    assert_eq!(times, [0, 30, 60, 90, 120]);
}

#[test]
fn r8b_storage_proof_exemption_loss_requires_a_new_flush() {
    let mut e = joined();
    e.enter_stuck();
    assert!(e.status().blocking_verified);
    e.platform.mutate(Mutation::PfDisable);
    let now = e.platform.now();
    assert!(!e.storage_proof_exemption(now));
    assert!(e.state_flush_pending);
    assert!(e.emergency_proof.is_none());
    e.platform.enabled = true;
    e.platform
        .inject_persistent(Call::Flush, Fault::ToolFail { effect: false });
    elapse(&mut e, 2);
    assert!(e.state_flush_pending);
    assert!(!e.status().emergency_blocking_verified);
}

#[test]
fn r8b_in_outage_success_cannot_back_recovered_emergency_proof() {
    let mut e = reboot_before_emergency();
    e.enter_stuck();
    assert_emergency(&mut e);
    e.platform.flush_times.clear();
    e.platform.inject_persistent(Call::Collect, Fault::ReadFail);
    e.next_full = 0;
    elapse(&mut e, 8);
    assert!(
        !e.platform.flush_times.is_empty(),
        "outage must include an Ok flush"
    );
    assert!(e.emergency_states_clean_at.is_none());
    assert!(e.emergency_proof.is_none());
    let in_outage_flush = e.emergency_flush_started_at.unwrap();
    assert!(in_outage_flush < e.emergency_proof_lost_at.unwrap());

    let recovery = e.platform.now();
    e.platform.clear_faults();
    e.platform
        .inject_persistent(Call::Flush, Fault::ToolFail { effect: true });
    elapse(&mut e, 2);
    assert!(!e.status().emergency_blocking_verified);
    assert!(e.emergency_states_clean_at.is_none());
    assert!(e.emergency_proof.is_none());
    assert_eq!(e.emergency_flush_started_at, Some(in_outage_flush));

    e.platform.clear_faults();
    elapse(&mut e, 4);
    assert_emergency(&mut e);
    let started = e.emergency_flush_started_at.unwrap();
    assert!(started.0 >= recovery);
    assert!(started > e.emergency_proof_lost_at.unwrap());
    assert!(e.emergency_proof.as_ref().unwrap().states_clean_at() >= started.0);
}

#[test]
fn r8b_guard_disturbance_without_any_prior_proof_raises_debt() {
    let mut e = reboot_before_emergency();
    e.verified_enforcement = false;
    e.emergency_proof = None;
    e.emergency_states_clean_at = None;
    e.state_flush_pending = false;
    e.platform.enabled = true;
    e.in_emergency_step = true;
    e.platform
        .inject_persistent(Call::ReadAnchor, Fault::ReadFail);
    e.platform
        .inject_persistent(Call::Flush, Fault::ToolFail { effect: false });
    let previous_loss = e.emergency_proof_lost_at;
    e.attempt_stateless_containment();
    assert!(e.state_flush_pending);
    assert!(e.emergency_proof_lost_at > previous_loss);
    assert!(e.emergency_states_clean_at.is_none());
    assert!(!e.status().emergency_blocking_verified);

    e.reset_emergency_frame();
    e.in_emergency_step = false;
    e.platform.clear_faults();
    while e.platform.now() < e.emergency_next_flush {
        e.platform.tick();
    }
    e.load_emergency().unwrap();
    assert!(e.emergency_flush_started_at.unwrap() > e.emergency_proof_lost_at.unwrap());
}

#[test]
fn r8b_join_and_rerender_preserve_base_flush_counts() {
    let mut e = joined();
    // Base Join flushes once, after loading PreTunnel. Installing Joined adds none.
    assert_eq!(e.platform.flush_times.len(), 1);
    assert!(!e.state_flush_pending);
    let old = e.platform.anchor.clone();
    let inputs = e.install.as_ref().unwrap().config.inputs.clone();
    let mut physical = inputs.physical().clone();
    physical.insert(
        inputs.selected().clone(),
        scupper_core::mac::DhcpPhase::AcquiringRebinding,
    );
    e.install.as_mut().unwrap().config.inputs = scupper_core::mac::Inputs::new(
        inputs.selected().clone(),
        inputs.endpoint().clone(),
        physical,
        inputs.tunnel().clone(),
        inputs.hop_limit().clone(),
    )
    .unwrap();
    e.platform.install = e.install.as_ref().unwrap().clone();
    e.platform.calls.clear();
    e.apply(Event::Repair(verify::Action::Rerender {
        form: Form::Joined,
    }));
    drive(&mut e, 100);
    assert_ne!(e.platform.anchor, old);
    assert!(e.platform.calls.contains(&Call::LoadAnchor));
    assert!(!e.platform.calls.contains(&Call::Flush));
    assert!(!e.state_flush_pending);
    assert!(matches!(e.status().enforcement, Verdict::Protected(_)));
}

#[test]
fn r8b_blocked_fresh_flush_debt_is_quiescent() {
    for capacity in [false, true] {
        let mut e = joined();
        e.reset_emergency_flush();
        if capacity {
            e.platform.mutate(Mutation::PfctlCapacity(40));
        } else {
            e.platform
                .inject_persistent(Call::CheckPfctl, Fault::ReadFail);
        }
        e.retry_pending_state_flush();
        assert!(e.state_flush_pending);
        assert!(e.is_quiescent());
    }
}

#[test]
fn r8b_verified_joined_losses_record_without_flushing_until_lockdown() {
    for loss in 0..4 {
        let mut e = joined();
        e.enter_stuck();
        let anchor = e.platform.anchor.clone();
        let previous_loss = e.emergency_proof_lost_at;
        e.platform.calls.clear();
        e.platform.flush_times.clear();
        match loss {
            0 => e.platform.inventory_race = true,
            1 => e.platform.inject(Call::Collect, 1, Fault::ReadFail),
            2 => {
                let pid = *e.platform.children.keys().next().unwrap();
                e.platform.procs.get_mut(&pid).unwrap().state = ProcState::Zombie;
            }
            _ => {
                let since = e.platform.now();
                e.invalidate_blocking(&Event::InvalidateObservations { since });
            }
        }
        e.next_full = 0;
        elapse(&mut e, 1);
        assert!(e.emergency_proof_lost_at > previous_loss, "loss {loss}");
        assert!(!e.emergency_loaded, "loss {loss}");
        assert!(e.verified_enforcement, "loss {loss}");
        assert_eq!(e.platform.anchor, anchor, "loss {loss}");
        assert!(!e.state_flush_pending, "loss {loss}");
        assert!(!e.platform.calls.contains(&Call::Flush), "loss {loss}");
        assert!(e.platform.flush_times.is_empty(), "loss {loss}");

        e.platform.inventory_race = false;
        e.platform.clear_faults();
        e.platform
            .inject_persistent(Call::Flush, Fault::ToolFail { effect: false });
        e.platform.mutate(Mutation::PfDisable);
        elapse(&mut e, 1);
        assert!(e.emergency_loaded, "loss {loss}");
        assert!(e.platform.calls.contains(&Call::Flush), "loss {loss}");
        assert!(e.state_flush_pending, "loss {loss}");
        assert!(!e.status().emergency_blocking_verified, "loss {loss}");
        e.platform.clear_faults();
        elapse(&mut e, 2);
        assert_emergency(&mut e);
        assert!(e.emergency_flush_started_at.unwrap() > e.emergency_proof_lost_at.unwrap());
    }
}

#[test]
fn r8b_intermittent_collect_loss_keeps_shared_flush_schedule() {
    for fail_final in [false, true] {
        let mut e = reboot_before_emergency();
        if !fail_final {
            e.enter_stuck();
            assert_emergency(&mut e);
        }
        e.platform.flush_times.clear();
        let start = e.platform.now();
        for second in 0..=120 {
            e.platform.clear_faults();
            if fail_final {
                // A healthy pre-flush collection followed by a failed final
                // collection must not force another flush on the next tick.
                e.platform.inject(Call::Collect, 2, Fault::ReadFail);
            } else if second % 2 == 0 {
                e.platform.inject_persistent(Call::Collect, Fault::ReadFail);
            }
            if fail_final {
                let _ = e.load_emergency();
            } else {
                e.run_until_quiescent(100);
            }
            if second < 120 {
                for _ in 0..20 {
                    e.platform.tick();
                }
            }
        }
        let times: Vec<_> = e.platform.flush_times.iter().map(|at| at - start).collect();
        assert!(times.len() <= 9, "final failure {fail_final}: {times:?}");
        assert!(
            times.len() >= 4,
            "containment refresh must continue: {times:?}"
        );
    }
}

#[test]
fn r8b_integrity_outage_invalidates_clean_evidence_without_a_proof() {
    for stateless in [false, true] {
        let mut e = reboot_before_emergency();
        e.enter_stuck();
        assert_emergency(&mut e);
        e.emergency_proof = None;
        e.verified_enforcement = false;
        assert!(e.emergency_states_clean_at.is_some());
        assert!(!e.emergency_observation_gap);
        let previous_loss = e.emergency_proof_lost_at;
        let previous_flush = e.emergency_flush_started_at;
        e.storage_waiting = stateless;
        e.platform
            .inject_persistent(Call::CheckTools, Fault::ReadFail);
        e.platform
            .inject_persistent(Call::CheckPfctl, Fault::ReadFail);
        e.platform.flush_times.clear();
        assert!(e.load_emergency().is_err());
        assert!(e.emergency_proof_lost_at > previous_loss);
        assert!(e.emergency_observation_gap);
        assert!(e.state_flush_pending);
        assert!(e.emergency_states_clean_at.is_none());
        assert_eq!(e.platform.flush_times, [] as [u64; 0]);

        e.platform.clear_faults();
        e.platform
            .inject_persistent(Call::Flush, Fault::ToolFail { effect: true });
        let _ = e.load_emergency();
        assert!(e.state_flush_pending);
        assert!(e.emergency_states_clean_at.is_none());
        assert_eq!(e.emergency_flush_started_at, previous_flush);
        assert!(!e.status().emergency_blocking_verified);
        e.platform.clear_faults();
        while e.platform.now() < e.emergency_next_flush {
            e.platform.tick();
        }
        assert!(matches!(e.load_emergency(), Ok(Verdict::Protected(_))));
        assert!(e.emergency_flush_started_at.unwrap() > e.emergency_proof_lost_at.unwrap());
    }
}

#[test]
fn r8b_readback_gap_recovery_reflushes_after_in_gap_success() {
    let mut e = reboot_before_emergency();
    e.enter_stuck();
    assert_emergency(&mut e);
    e.platform
        .inject_persistent(Call::ReadAnchor, Fault::ReadFail);
    e.platform.flush_times.clear();
    assert!(e.load_emergency().is_err());
    assert_ne!(e.platform.flush_times, [] as [u64; 0]);
    let in_gap = e.emergency_flush_started_at.unwrap();
    let flushes = e.platform.flush_times.len();
    for _ in 0..20 {
        e.platform.tick();
    }
    let recovery = e.platform.now();
    e.platform.clear_faults();
    let verdict = e.load_emergency().unwrap();
    assert!(matches!(verdict, Verdict::Protected(_)));
    assert!(e.platform.flush_times.len() > flushes);
    let started = e.emergency_flush_started_at.unwrap();
    assert!(started > in_gap);
    assert!(started.0 >= recovery);
    assert!(started > e.emergency_proof_lost_at.unwrap());
}

#[test]
fn r8c_tools_check_alone_invalidates_clean_evidence_without_a_proof() {
    let mut e = reboot_before_emergency();
    e.enter_stuck();
    assert_emergency(&mut e);
    e.emergency_proof = None;
    e.verified_enforcement = false;
    assert!(e.emergency_states_clean_at.is_some());
    assert!(!e.emergency_observation_gap);
    let previous_loss = e.emergency_proof_lost_at;
    e.platform.calls.clear();
    e.platform.flush_times.clear();
    e.platform
        .inject_persistent(Call::CheckTools, Fault::ReadFail);
    assert!(e.load_emergency().is_err());
    assert!(e.platform.calls.contains(&Call::CheckTools));
    assert!(e.platform.calls.contains(&Call::CheckPfctl));
    // Pfctl remains healthy; only the all-tools check fails. The outage must
    // invalidate clean verification evidence even with no published proof.
    assert!(e.emergency_proof_lost_at > previous_loss);
    assert!(e.emergency_observation_gap);
    assert!(e.emergency_states_clean_at.is_none());
    assert!(e.emergency_proof.is_none());
    assert!(!e.status().emergency_blocking_verified);
    let in_gap_flush = e.emergency_flush_started_at.unwrap();

    e.platform.clear_faults();
    e.platform
        .inject_persistent(Call::Flush, Fault::ToolFail { effect: true });
    assert!(e.load_emergency().is_err());
    assert!(e.state_flush_pending);
    assert!(e.emergency_states_clean_at.is_none());
    assert_eq!(e.emergency_flush_started_at, Some(in_gap_flush));
    assert!(!e.status().emergency_blocking_verified);
    e.platform.clear_faults();
    while e.platform.now() < e.emergency_next_flush {
        e.platform.tick();
    }
    assert!(matches!(e.load_emergency(), Ok(Verdict::Protected(_))));
    assert!(e.emergency_flush_started_at.unwrap() > e.emergency_proof_lost_at.unwrap());
}

#[test]
fn r8h_foreign_error_uses_existing_last_error_record_and_clear_rules() {
    use crate::platform::ForeignClass;
    for class in [
        ForeignClass::Filter,
        ForeignClass::Translation,
        ForeignClass::Table,
        ForeignClass::Dummynet,
        ForeignClass::Child,
    ] {
        let mut e = fresh();
        // Reuse the existing arbitrary-error injection at the platform boundary.
        e.platform.child_pin_error = Some(SysError::ForeignAnchorContent(class));
        e.submit(Request {
            id: 1,
            kind: RequestKind::Join,
        })
        .unwrap();
        drive(&mut e, 200);
        let reason = Reason::ForeignAnchorContent(class);
        assert_eq!(e.machine.durable().last_error, Some(reason.clone()));
        assert_eq!(
            e.machine.failure().unwrap().to_string(),
            format!(
                "foreign {class} configuration in the helper's pf anchor; the helper cannot remove it with its own operations"
            )
        );
        assert_eq!(
            e.snapshot.machine.to_core().unwrap().last_error,
            Some(reason)
        );
        e.platform.child_pin_error = None;
        drive(&mut e, 400);
        assert_eq!(e.machine.durable().last_error, None);
        assert!(matches!(e.status().enforcement, Verdict::Protected(_)));
    }
}

#[test]
fn r8h_anchor_table_error_changes_status_reason_but_preserves_transitions() {
    use crate::platform::ForeignClass;
    let old = Reason::Observation("foreign content in owned anchor");
    let foreign = Reason::ForeignAnchorContent(ForeignClass::Table);
    // Old diagnostic literals absent from the current producer pool use the
    // existing persisted-observation fallback when converted from snapshots.
    let persisted_old = Reason::Observation("persisted effect failure");
    let normalize = |mut durable: scupper_core::mac::lifecycle::Durable| {
        for reason in [
            &mut durable.last_error,
            &mut durable.enforcement_error,
            &mut durable.reference_error,
        ] {
            if reason.as_ref() == Some(&foreign) || reason.as_ref() == Some(&persisted_old) {
                *reason = Some(old.clone());
            }
        }
        for (_, reason) in &mut durable.cleanup_errors {
            if *reason == foreign || *reason == persisted_old {
                *reason = old.clone();
            }
        }
        durable
    };
    let mut previous = fresh();
    let mut typed = fresh();
    previous.platform.anchor_read_error = Some(SysError::Failed("foreign content in owned anchor"));
    typed.platform.anchor_read_error = Some(SysError::ForeignAnchorContent(ForeignClass::Table));
    for engine in [&mut previous, &mut typed] {
        engine
            .submit(Request {
                id: 1,
                kind: RequestKind::Join,
            })
            .unwrap();
    }
    let mut saw_foreign = false;
    for iteration in 0..500 {
        if iteration == 150 {
            previous.platform.anchor_read_error = None;
            typed.platform.anchor_read_error = None;
        }
        tick(&mut previous);
        tick(&mut typed);
        assert_eq!(typed.mode(), previous.mode());
        assert_eq!(typed.machine.plan(), previous.machine.plan());
        assert_eq!(typed.machine.pending(), previous.machine.pending());
        assert_eq!(
            normalize(typed.machine.durable().clone()),
            normalize(previous.machine.durable().clone())
        );
        assert_eq!(
            normalize(typed.snapshot.machine.to_core().unwrap()),
            normalize(previous.snapshot.machine.to_core().unwrap())
        );
        assert_eq!(typed.platform.calls, previous.platform.calls);
        assert_eq!(typed.request_completed(1), previous.request_completed(1));
        let status = typed.status();
        let old_status = previous.status();
        if status.enforcement == Verdict::NotProtected(foreign.clone()) {
            saw_foreign = true;
            assert_eq!(old_status.enforcement, Verdict::NotProtected(old.clone()));
            assert_eq!(status.text, format!("not protected: {foreign}"));
        }
    }
    assert!(
        saw_foreign,
        "anchor error must reach consumer-facing status"
    );
    assert!(matches!(typed.status().enforcement, Verdict::Protected(_)));
    assert_eq!(typed.machine.failure(), None);
}
