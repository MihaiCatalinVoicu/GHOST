use ghost_client_mls::moderation_case::*;

fn target() -> TargetRef {
    TargetRef {
        kind: 1,
        epoch: 7,
        operation: [3; 16],
        author: [4; 32],
        content_hash: [5; 32],
    }
}
fn flag(author: u8, epoch: u64, minute: u64, op: u8) -> CaseEvent {
    CaseEvent::Flag(FlagEvent {
        channel: [1; 32],
        case_id: [2; 32],
        author: [author; 32],
        operation: [op; 16],
        epoch,
        author_minute: minute,
        target: target(),
        payload_hash: [6; 32],
    })
}
fn appeal(epoch: u64, minute: u64, op: u8) -> CaseEvent {
    CaseEvent::Appeal(AppealEvent {
        channel: [1; 32],
        case_id: [2; 32],
        author: [4; 32],
        operation: [op; 16],
        epoch,
        author_minute: minute,
        target_author: [4; 32],
        payload_hash: [7; 32],
    })
}
fn decision(moderator: u8, epoch: u64, minute: u64, op: u8, action: DecisionAction) -> CaseEvent {
    CaseEvent::ModeratorDecision(ModeratorDecisionEvent {
        channel: [1; 32],
        case_id: [2; 32],
        moderator: [moderator; 32],
        operation: [op; 16],
        epoch,
        author_minute: minute,
        action,
        payload_hash: [8; 32],
    })
}
fn projection() -> CaseProjection {
    CaseProjection::new([1; 32], [2; 32], target())
}

#[test]
fn flag_and_appeal_selection_is_order_independent_and_appeal_does_not_resolve() {
    let mut p = projection();
    assert_eq!(p.apply(flag(8, 9, 2, 9)), ApplyOutcome::Accepted);
    assert_eq!(p.apply(flag(8, 8, 3, 8)), ApplyOutcome::Accepted);
    assert_eq!(p.selected_flags()[0].epoch, 8);
    assert_eq!(p.apply(appeal(10, 1, 10)), ApplyOutcome::Accepted);
    assert_eq!(p.apply(appeal(9, 1, 9)), ApplyOutcome::Accepted);
    assert_eq!(p.appeal().unwrap().epoch, 9);
    assert_eq!(p.moderation_state(), ModerationState::Open);
}

#[test]
fn decision_tie_break_and_expiry_preserve_resolve() {
    let mut p = projection();
    assert_eq!(p.apply(flag(8, 1, 1, 1)), ApplyOutcome::Accepted);
    assert_eq!(
        p.apply(decision(9, 4, 2, 2, DecisionAction::Resolve)),
        ApplyOutcome::Accepted
    );
    assert_eq!(
        p.apply(decision(8, 4, 2, 2, DecisionAction::Reopen)),
        ApplyOutcome::Accepted
    );
    assert_eq!(p.moderation_state(), ModerationState::Resolved);
    p.set_target_state(TargetState::Expired);
    assert_eq!(p.target_state(), TargetState::Expired);
    assert_eq!(p.moderation_state(), ModerationState::Resolved);
}

#[test]
fn limits_are_independent_and_conflicts_are_refused() {
    let mut p = projection();
    for i in 0..128 {
        assert_eq!(
            p.apply(flag((i + 10) as u8, 1, i, (i + 1) as u8)),
            ApplyOutcome::Accepted
        );
    }
    assert_eq!(
        p.apply(flag(250, 1, 1, 250)),
        ApplyOutcome::Refused(CaseEventError::FlagLimit)
    );
    assert_eq!(p.apply(appeal(1, 1, 1)), ApplyOutcome::Accepted);
    assert_eq!(p.apply(appeal(1, 1, 1)), ApplyOutcome::Duplicate);
    assert_eq!(
        p.apply(decision(7, 1, 1, 1, DecisionAction::Resolve)),
        ApplyOutcome::Accepted
    );
    assert_eq!(
        p.apply(decision(7, 1, 1, 1, DecisionAction::Reopen)),
        ApplyOutcome::Refused(CaseEventError::Conflict)
    );
    for i in 1..32 {
        assert_eq!(
            p.apply(decision(
                i as u8,
                1,
                i as u64 + 1,
                i as u8 + 1,
                DecisionAction::Resolve
            )),
            ApplyOutcome::Accepted
        );
    }
    assert_eq!(
        p.apply(decision(99, 1, 99, 99, DecisionAction::Resolve)),
        ApplyOutcome::Refused(CaseEventError::DecisionLimit)
    );
}

#[test]
fn case_target_and_appeal_author_are_bound() {
    let mut p = projection();
    let mut wrong = flag(8, 1, 1, 1);
    if let CaseEvent::Flag(ref mut f) = wrong {
        f.case_id = [9; 32];
    }
    assert_eq!(
        p.apply(wrong),
        ApplyOutcome::Refused(CaseEventError::WrongCase)
    );
    assert_eq!(p.apply(flag(8, 1, 1, 1)), ApplyOutcome::Accepted);
    let mut wrong_appeal = appeal(1, 1, 1);
    if let CaseEvent::Appeal(ref mut a) = wrong_appeal {
        a.author = [8; 32];
    }
    assert_eq!(
        p.apply(wrong_appeal),
        ApplyOutcome::Refused(CaseEventError::AppealNotByTarget)
    );
}

#[test]
fn unestablished_cases_reject_decisions_and_unavailable_first_flags() {
    let mut p = projection();
    assert_eq!(
        p.apply(decision(9, 1, 1, 1, DecisionAction::Resolve)),
        ApplyOutcome::Refused(CaseEventError::CaseNotEstablished)
    );
    assert_eq!(
        p.apply(appeal(1, 1, 1)),
        ApplyOutcome::Refused(CaseEventError::CaseNotEstablished)
    );
    p.set_target_state(TargetState::Missing);
    assert_eq!(
        p.apply(flag(8, 1, 1, 1)),
        ApplyOutcome::Refused(CaseEventError::TargetUnavailable)
    );
    assert!(!p.is_established());
}

#[test]
fn same_event_identity_with_different_authenticated_payload_is_conflict() {
    let mut p = projection();
    assert_eq!(p.apply(flag(8, 1, 1, 1)), ApplyOutcome::Accepted);
    let mut changed = flag(8, 1, 1, 1);
    if let CaseEvent::Flag(ref mut event) = changed {
        event.payload_hash = [99; 32];
    }
    assert_eq!(
        p.apply(changed),
        ApplyOutcome::Refused(CaseEventError::Conflict)
    );
}
