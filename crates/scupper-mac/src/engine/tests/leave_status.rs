use super::*;
use crate::platform::ForeignClass;

const CHILD_BLOCKED: &str = "leaving: anchor blocked: foreign child configuration in test.owned/anchor; the helper cannot remove it; restarting the Mac clears the current kernel configuration, but whatever created it may recreate it";
const FILTER_BLOCKED: &str = "leaving: anchor blocked: foreign filter configuration in test.owned/anchor; the helper cannot remove it; restarting the Mac clears the current kernel configuration, but whatever created it may recreate it";
const TABLE_BLOCKED: &str = "leaving: anchor blocked: foreign table configuration in test.owned/anchor; the helper cannot remove it; restarting the Mac clears the current kernel configuration, but whatever created it may recreate it";

fn blocked(class: ForeignClass) -> Engine<FakePlatform> {
    let mut e = joined();
    e.platform.anchor_remove_error = Some(SysError::ForeignAnchorContent(class));
    leave(&mut e, 2);
    e.run_until_quiescent(100);
    e
}

fn removals(e: &Engine<FakePlatform>) -> usize {
    e.platform
        .calls
        .iter()
        .filter(|call| **call == Call::RemoveAnchor)
        .count()
}

#[test]
fn child_blocked_leave_retries_indefinitely_at_exact_deadlines() {
    let mut e = blocked(ForeignClass::Child);
    let base = e.platform.now();
    assert_eq!(e.status().text, CHILD_BLOCKED);
    for (delay, offset) in [
        (1, 1),
        (2, 3),
        (4, 7),
        (8, 15),
        (16, 31),
        (32, 63),
        (60, 123),
        (60, 183),
        (60, 243),
    ] {
        e.retry_leave();
        assert_eq!(e.leave_delay, delay);
        assert_eq!(e.next_leave, base + offset);
        let before = removals(&e);
        for _ in 0..20 {
            e.retry_leave();
        }
        assert_eq!(removals(&e), before);
        e.platform
            .pause(Duration::from_secs(delay), Deadline(base + offset));
        e.run_until_quiescent(100);
        assert_eq!(removals(&e), before + 1);
        assert_eq!(e.status().text, CHILD_BLOCKED);
        assert!(e.machine.durable().leaving);
        assert!(!e.left_verified);
        assert!(!e.request_completed(2));
    }
}

#[test]
fn table_blocked_leave_clears_after_success() {
    let mut e = blocked(ForeignClass::Table);
    assert_eq!(e.status().text, TABLE_BLOCKED);
    elapse(&mut e, 3);
    assert_eq!(e.status().text, TABLE_BLOCKED);
    assert!(!e.request_completed(2));
    e.platform.anchor_remove_error = None;
    elapse(&mut e, 10);
    assert_left(&mut e, 2);
    assert_eq!(e.leave_anchor_foreign, None);
}

#[test]
fn unknown_removal_failure_has_plain_leave_status() {
    let mut e = joined();
    e.platform.anchor_remove_error = Some(SysError::Unknown);
    leave(&mut e, 2);
    e.run_until_quiescent(100);
    assert_eq!(e.status().text, "leaving: anchor");
    assert!(!e.request_completed(2));
}

#[test]
fn different_removal_failure_clears_foreign_leave_status() {
    let mut e = blocked(ForeignClass::Child);
    assert_eq!(e.status().text, CHILD_BLOCKED);
    e.platform.anchor_remove_error = Some(SysError::Unknown);
    elapse(&mut e, 2);
    assert_eq!(e.status().text, "leaving: anchor");
    assert_eq!(e.leave_anchor_foreign, None);
    assert!(!e.request_completed(2));
}

#[test]
fn new_leave_has_no_foreign_status_before_its_own_attempt() {
    let mut e = blocked(ForeignClass::Child);
    assert_eq!(e.status().text, CHILD_BLOCKED);
    let before = removals(&e);
    leave(&mut e, 3);
    assert_eq!(removals(&e), before);
    assert_eq!(e.status().text, "leaving: cleanup");
    assert_eq!(e.leave_anchor_foreign, None);
    e.run_until_quiescent(100);
    assert_eq!(e.status().text, CHILD_BLOCKED);
    assert!(removals(&e) > before);
    assert!(!e.request_completed(3));
}

#[test]
fn successful_removal_clears_foreign_status_with_dns_still_pending() {
    let mut e = joined();
    e.platform
        .inject_persistent(Call::CleanupDns, Fault::ToolFail { effect: false });
    e.platform.anchor_remove_error = Some(SysError::ForeignAnchorContent(ForeignClass::Table));
    leave(&mut e, 2);
    e.run_until_quiescent(100);
    assert_eq!(e.status().text, TABLE_BLOCKED);
    e.platform.anchor_remove_error = None;
    elapse(&mut e, 2);
    assert_eq!(e.status().text, "leaving: DNS key");
    assert_eq!(e.leave_anchor_foreign, None);
    assert!(e.machine.durable().leaving);
    assert!(!e.left_verified);
    assert!(!e.request_completed(2));
    e.platform.clear_faults();
    elapse(&mut e, 10);
    assert_left(&mut e, 2);
}

#[test]
fn foreign_failure_from_another_operation_does_not_label_leave() {
    let mut e = joined();
    e.machine = Machine::restart(Durable {
        last_error: Some(Reason::ForeignAnchorContent(ForeignClass::Child)),
        ..e.machine.durable().clone()
    });
    assert!(!e.status().text.contains("anchor blocked"));
    leave(&mut e, 2);
    assert_eq!(e.status().text, "leaving: cleanup");
    e.run_until_quiescent(100);
    assert_left(&mut e, 2);
}

#[test]
fn stuck_leave_reports_foreign_anchor_until_removal_succeeds() {
    let mut e = joined();
    e.enter_stuck();
    e.platform.anchor_remove_error = Some(SysError::ForeignAnchorContent(ForeignClass::Filter));
    leave(&mut e, 2);
    e.run_until_quiescent(100);
    assert_eq!(e.mode, Mode::Stuck);
    assert!(e.emergency_revoked);
    assert!(e.stuck_leave.is_some());
    assert!(!e.machine.durable().leaving);
    assert!(!e.machine.durable().leave_requested);
    assert_eq!(e.status().text, FILTER_BLOCKED);
    assert!(!e.left_verified);
    assert!(!e.request_completed(2));

    e.platform.anchor_remove_error = None;
    elapse(&mut e, 2);
    assert_eq!(e.outcome, Outcome::Exit0);
    assert_eq!(e.status().text, "left");
    assert!(
        e.committed
            .requests
            .iter()
            .any(|request| { request.id == 2 && request.kind == snapshot::RequestKind::LeaveDone })
    );
    assert_left_resources(&e);
    assert_eq!(e.leave_anchor_foreign, None);
}
