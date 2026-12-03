use super::*;

#[test]
fn release_failure_is_journaled_and_retried_after_restart() {
    let mut e = joined();
    let name = e.platform.held_utun.clone();
    assert!(name.is_some());
    leave(&mut e, 2);
    before_pending(&mut e, Step::ReleaseUtun);
    e.platform
        .inject_persistent(Call::ReleaseUtun, Fault::ReadFail);
    tick(&mut e);
    drive(&mut e, 20);
    assert_eq!(e.platform.held_utun, name);
    assert!(
        e.machine
            .durable()
            .pending_cleanup
            .contains(&Step::ReleaseUtun)
    );
    assert!(
        e.committed
            .machine
            .to_core()
            .unwrap()
            .pending_cleanup
            .contains(&Step::ReleaseUtun)
    );
    let mut p = e.into_platform();
    p.restart();
    let mut e = Engine::start(p).unwrap();
    drive(&mut e, 500);
    assert_left(&mut e, 2);
    assert!(e.platform.held_utun.is_none());
    assert!(e.platform.calls.contains(&Call::ReleaseUtun));
}

#[test]
fn blocked_anchor_retains_utun_in_normal_and_stuck_leave() {
    for stuck in [false, true] {
        let mut e = joined();
        let name = e.platform.held_utun.clone();
        e.platform.calls.clear();
        e.platform.anchor_remove_error =
            Some(SysError::ForeignAnchorContent(verify::ForeignClass::Child));
        if stuck {
            e.enter_stuck();
        }
        leave(&mut e, 2);
        elapse(&mut e, 300);
        assert_eq!(e.platform.held_utun, name);
        assert!(!e.platform.calls.contains(&Call::ReleaseUtun));
        assert!(
            e.platform
                .calls
                .iter()
                .filter(|call| **call == Call::RemoveAnchor)
                .count()
                > 3
        );
        assert!(!e.request_completed(2));
        assert!(
            e.committed
                .machine
                .to_core()
                .unwrap()
                .pending_cleanup
                .contains(&Step::ReleaseUtun)
        );
        e.platform.anchor_remove_error = None;
        elapse(&mut e, 65);
        assert!(e.platform.held_utun.is_none());
        if stuck {
            assert_eq!(e.outcome, Outcome::Exit0);
            assert!(
                e.committed
                    .requests
                    .iter()
                    .any(|request| request.id == 2
                        && request.kind == snapshot::RequestKind::LeaveDone)
            );
        } else {
            assert!(e.request_completed(2));
        }
    }
}

#[test]
fn unsuccessful_spawn_paths_retain_the_handle() {
    for mismatch in [false, true] {
        let mut e = fresh();
        e.submit(Request {
            id: 1,
            kind: RequestKind::Join,
        })
        .unwrap();
        before_pending(&mut e, Step::StartChild);
        if mismatch {
            e.platform.spawn_image = Some(platform::ImageId {
                uuid: [88; 16],
                uniqueid: 1234,
            });
        } else {
            e.platform
                .inject(Call::Spawn, 1, Fault::SpawnHang { child: true });
        }
        e.platform.calls.clear();
        assert!(e.execute(Step::StartChild).is_err());
        assert!(e.platform.held_utun.is_some());
        assert!(!e.platform.calls.contains(&Call::ReleaseUtun));
        // Even an additional confirmed sweep must leave the adapter's fd alone.
        assert!(e.confirm_sweep());
        assert!(e.platform.held_utun.is_some());
    }
}

#[test]
fn recover_release_failure_retains_handle_until_retry_and_rejoins() {
    let mut e = joined();
    e.apply(Event::Repair(verify::Action::RecreateChild));
    before_pending(&mut e, Step::ReleaseUtun);
    let name = e.platform.held_utun.clone();
    e.platform
        .inject_persistent(Call::ReleaseUtun, Fault::ReadFail);
    elapse(&mut e, 3);
    assert_eq!(e.platform.held_utun, name);
    assert!(e.machine.plan().contains(&Step::ReleaseUtun));
    assert_eq!(
        e.machine.failure(),
        Some(&Reason::Observation("utun release unconfirmed"))
    );
    e.platform.clear_faults();
    elapse(&mut e, 10);
    assert_eq!(
        e.machine.status_at(&Clock(e.platform.now())),
        scupper_core::mac::lifecycle::ConnectionStatus::Joined
    );
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]
    #[test]
    fn blocked_leave_release_order_survives_faults_stuck_mode_and_restarts(
        stuck in proptest::prelude::any::<bool>(),
        actions in proptest::collection::vec(0u8..4, 1..25),
    ) {
        let mut e = joined();
        if stuck { e.enter_stuck(); }
        e.platform.calls.clear();
        e.platform.anchor_remove_error = Some(SysError::ForeignAnchorContent(verify::ForeignClass::Child));
        leave(&mut e, 2);
        elapse(&mut e, 2); // Persist the admitted Leave before a possible restart.
        for action in actions {
            match action {
                0 => e.platform.inject(Call::Processes, 1, Fault::Incomplete),
                1 => e.platform.inject(Call::CleanupDns, 1, Fault::ReadFail),
                2 => {
                    let mut p = e.into_platform();
                    p.restart();
                    p.calls.clear();
                    e = Engine::start(p).unwrap();
                }
                _ => {}
            }
            elapse(&mut e, 2);
            proptest::prop_assert!(!e.platform.calls.contains(&Call::ReleaseUtun));
            proptest::prop_assert!(e.platform.anchor.is_some());
            proptest::prop_assert!(!e.committed.machine.pending_cleanup.is_empty());
            proptest::prop_assert!(e.committed.machine.to_core().unwrap().pending_cleanup.contains(&Step::ReleaseUtun));
        }
        e.platform.anchor_remove_error = None;
        e.platform.clear_faults();
        elapse(&mut e, 65);
        proptest::prop_assert!(e.platform.held_utun.is_none());
        proptest::prop_assert!(e.platform.anchor.is_none());
        proptest::prop_assert!(e.committed.machine.pending_cleanup.is_empty());
    }
}
