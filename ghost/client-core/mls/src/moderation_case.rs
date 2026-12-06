//! ADR-75/A bounded local case projection.
//!
//! The caller supplies events that have already passed MLS authentication and role/policy
//! validation. This module only binds them to one exact case and computes a deterministic local
//! projection; it has no wire codec, persistence, network, membership, or sanction effects.
//!
//! Appeal deduplication is intentionally bounded to the currently retained minimum candidate.
//! Receive/storage integration must add its own bounded event-history reservation if it needs to
//! recognize a replay or conflict for an appeal superseded by a smaller candidate; this projection
//! does not invent an unbounded ledger.

pub const MAX_FLAGS_PER_CASE: usize = 128;
pub const MAX_DECISIONS_PER_CASE: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TargetRef {
    pub kind: u8,
    pub epoch: u64,
    pub operation: [u8; 16],
    pub author: [u8; 32],
    pub content_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TargetState {
    Present,
    Missing,
    Expired,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DecisionAction {
    Resolve,
    Reopen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlagEvent {
    pub channel: [u8; 32],
    pub case_id: [u8; 32],
    pub author: [u8; 32],
    pub operation: [u8; 16],
    pub epoch: u64,
    pub author_minute: u64,
    pub target: TargetRef,
    /// Digest of the authenticated canonical payload, including closed reason fields.
    pub payload_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppealEvent {
    pub channel: [u8; 32],
    pub case_id: [u8; 32],
    pub author: [u8; 32],
    pub operation: [u8; 16],
    pub epoch: u64,
    pub author_minute: u64,
    pub target_author: [u8; 32],
    /// Digest of the authenticated canonical payload, including the appeal code.
    pub payload_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeratorDecisionEvent {
    pub channel: [u8; 32],
    pub case_id: [u8; 32],
    pub moderator: [u8; 32],
    pub operation: [u8; 16],
    pub epoch: u64,
    pub author_minute: u64,
    pub action: DecisionAction,
    /// Digest of the authenticated canonical payload, including the decision code.
    pub payload_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseEvent {
    Flag(FlagEvent),
    Appeal(AppealEvent),
    ModeratorDecision(ModeratorDecisionEvent),
}

impl CaseEvent {
    fn channel(self) -> [u8; 32] {
        match self {
            Self::Flag(e) => e.channel,
            Self::Appeal(e) => e.channel,
            Self::ModeratorDecision(e) => e.channel,
        }
    }

    fn case_id(self) -> [u8; 32] {
        match self {
            Self::Flag(e) => e.case_id,
            Self::Appeal(e) => e.case_id,
            Self::ModeratorDecision(e) => e.case_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseEventError {
    WrongChannel,
    WrongCase,
    WrongTarget,
    CaseNotEstablished,
    TargetUnavailable,
    AppealNotByTarget,
    FlagLimit,
    DecisionLimit,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    Accepted,
    Duplicate,
    Ignored,
    Refused(CaseEventError),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModerationState {
    Open,
    Resolved,
}

pub struct CaseProjection {
    channel: [u8; 32],
    case_id: [u8; 32],
    target: TargetRef,
    target_state: TargetState,
    flags: Vec<FlagEvent>,
    appeal: Option<AppealEvent>,
    decisions: Vec<ModeratorDecisionEvent>,
    established: bool,
}

impl CaseProjection {
    pub fn new(channel: [u8; 32], case_id: [u8; 32], target: TargetRef) -> Self {
        Self {
            channel,
            case_id,
            target,
            target_state: TargetState::Present,
            flags: Vec::new(),
            appeal: None,
            decisions: Vec::new(),
            established: false,
        }
    }

    pub fn set_target_state(&mut self, state: TargetState) {
        self.target_state = state;
    }

    pub fn target_state(&self) -> TargetState {
        self.target_state
    }

    pub fn moderation_state(&self) -> ModerationState {
        match self.latest_decision().map(|d| d.action) {
            Some(DecisionAction::Resolve) => ModerationState::Resolved,
            Some(DecisionAction::Reopen) | None => ModerationState::Open,
        }
    }

    pub fn is_established(&self) -> bool {
        self.established
    }

    pub fn target(&self) -> TargetRef {
        self.target
    }

    pub fn flags(&self) -> &[FlagEvent] {
        &self.flags
    }

    pub fn selected_flags(&self) -> Vec<FlagEvent> {
        let mut selected = Vec::new();
        for flag in &self.flags {
            if let Some(existing) = selected
                .iter_mut()
                .find(|f: &&mut FlagEvent| f.author == flag.author)
            {
                if flag_key(flag) < flag_key(existing) {
                    *existing = *flag;
                }
            } else {
                selected.push(*flag);
            }
        }
        selected.sort_by_key(|f| f.author);
        selected
    }

    pub fn appeal(&self) -> Option<AppealEvent> {
        self.appeal
    }

    pub fn decisions(&self) -> &[ModeratorDecisionEvent] {
        &self.decisions
    }

    pub fn latest_decision(&self) -> Option<ModeratorDecisionEvent> {
        self.decisions.iter().copied().max_by_key(decision_key)
    }

    pub fn apply(&mut self, event: CaseEvent) -> ApplyOutcome {
        if event.channel() != self.channel {
            return ApplyOutcome::Refused(CaseEventError::WrongChannel);
        }
        if event.case_id() != self.case_id {
            return ApplyOutcome::Refused(CaseEventError::WrongCase);
        }
        if !self.established {
            match event {
                CaseEvent::Flag(_) if self.target_state == TargetState::Present => {}
                CaseEvent::Flag(_) => {
                    return ApplyOutcome::Refused(CaseEventError::TargetUnavailable)
                }
                CaseEvent::Appeal(_) | CaseEvent::ModeratorDecision(_) => {
                    return ApplyOutcome::Refused(CaseEventError::CaseNotEstablished)
                }
            }
        }
        match event {
            CaseEvent::Flag(flag) => {
                if flag.target != self.target {
                    return ApplyOutcome::Refused(CaseEventError::WrongTarget);
                }
                if let Some(previous) = self
                    .flags
                    .iter()
                    .find(|f| same_key(&CaseEvent::Flag(**f), &event))
                {
                    return if *previous == flag {
                        ApplyOutcome::Duplicate
                    } else {
                        ApplyOutcome::Refused(CaseEventError::Conflict)
                    };
                }
                if self.flags.len() >= MAX_FLAGS_PER_CASE {
                    return ApplyOutcome::Refused(CaseEventError::FlagLimit);
                }
                self.flags.push(flag);
                self.established = true;
                ApplyOutcome::Accepted
            }
            CaseEvent::Appeal(appeal) => {
                if appeal.author != self.target.author || appeal.target_author != self.target.author
                {
                    return ApplyOutcome::Refused(CaseEventError::AppealNotByTarget);
                }
                if let Some(previous) = self.appeal {
                    if same_key(&CaseEvent::Appeal(previous), &event) {
                        return if previous == appeal {
                            ApplyOutcome::Duplicate
                        } else {
                            ApplyOutcome::Refused(CaseEventError::Conflict)
                        };
                    }
                    return if appeal_key(&appeal) < appeal_key(&previous) {
                        self.appeal = Some(appeal);
                        ApplyOutcome::Accepted
                    } else {
                        ApplyOutcome::Ignored
                    };
                }
                self.appeal = Some(appeal);
                ApplyOutcome::Accepted
            }
            CaseEvent::ModeratorDecision(decision) => {
                if let Some(previous) = self
                    .decisions
                    .iter()
                    .find(|d| same_key(&CaseEvent::ModeratorDecision(**d), &event))
                {
                    return if *previous == decision {
                        ApplyOutcome::Duplicate
                    } else {
                        ApplyOutcome::Refused(CaseEventError::Conflict)
                    };
                }
                if self.decisions.len() >= MAX_DECISIONS_PER_CASE {
                    return ApplyOutcome::Refused(CaseEventError::DecisionLimit);
                }
                self.decisions.push(decision);
                ApplyOutcome::Accepted
            }
        }
    }
}

fn flag_key(flag: &FlagEvent) -> (u64, u64, [u8; 16]) {
    (flag.epoch, flag.author_minute, flag.operation)
}

fn appeal_key(appeal: &AppealEvent) -> (u64, u64, [u8; 16]) {
    (appeal.epoch, appeal.author_minute, appeal.operation)
}

fn decision_key(decision: &ModeratorDecisionEvent) -> (u64, u64, [u8; 16], [u8; 32]) {
    (
        decision.epoch,
        decision.author_minute,
        decision.operation,
        decision.moderator,
    )
}

fn same_key(left: &CaseEvent, right: &CaseEvent) -> bool {
    match (left, right) {
        (CaseEvent::Flag(a), CaseEvent::Flag(b)) => {
            a.author == b.author && a.operation == b.operation
        }
        (CaseEvent::Appeal(a), CaseEvent::Appeal(b)) => {
            a.author == b.author && a.operation == b.operation
        }
        (CaseEvent::ModeratorDecision(a), CaseEvent::ModeratorDecision(b)) => {
            a.moderator == b.moderator && a.operation == b.operation
        }
        _ => false,
    }
}
