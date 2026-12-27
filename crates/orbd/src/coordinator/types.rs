//! Coordinator-internal records: requests, stored results, command rows.

use crate::model::{
    Action, CommandOutcome, FailureCode, InvocationId, JobBudget, OperationId, OrbId, OrbState,
    ProcessDisposition, SnapshotDisposition, StableOrbState,
};
use orbd_proto::control::v1 as pb;
use serde::{Deserialize, Serialize};

/// When a job's work, its cleanup and its answer to Amp are due (Unix ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadlines {
    pub start_ms: u64,
    pub work_ms: u64,
    pub cleanup_ms: u64,
    pub dispatch_ms: u64,
}

impl Deadlines {
    /// Of a job starting now.
    pub fn from_start(budget: JobBudget, start_ms: u64) -> Self {
        let at = |d: std::time::Duration| start_ms.saturating_add(d.as_millis() as u64);
        Self {
            start_ms,
            work_ms: at(budget.work),
            cleanup_ms: at(budget.cleanup),
            dispatch_ms: at(budget.dispatch),
        }
    }

    /// Of a job whose client returns in `remaining_ms`: never later than that, nor than
    /// the budget from now.
    pub fn from_remaining(budget: JobBudget, now_ms: u64, remaining_ms: u64) -> Self {
        let whole = budget.dispatch.as_millis() as u64;
        let used = whole.saturating_sub(remaining_ms);
        Self::from_start(budget, now_ms.saturating_sub(used))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ReqAction {
    Spawn {
        image_ref: String,
        snapshot_id: Option<String>,
    },
    Pause {
        snapshot_id: Option<String>,
    },
    Delete,
}

impl ReqAction {
    pub fn budget(&self) -> JobBudget {
        match self {
            Self::Pause {
                snapshot_id: Some(_),
            } => JobBudget::SNAPSHOT_PAUSE,
            Self::Pause { snapshot_id: None } | Self::Spawn { .. } | Self::Delete => {
                JobBudget::STANDARD
            }
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Spawn { .. } => "spawn",
            Self::Pause { .. } => "pause",
            Self::Delete => "delete",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReqStatus {
    Queued,
    Active,
    Finished,
}

impl ReqStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Active => "active",
            Self::Finished => "finished",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => Self::Queued,
            "active" => Self::Active,
            "finished" => Self::Finished,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Req {
    pub invocation_id: InvocationId,
    pub offering_id: crate::model::OfferingId,
    pub amp_endpoint: crate::model::AmpEndpointId,
    pub amp_orb_id: crate::model::AmpOrbId,
    pub action: ReqAction,
    pub fingerprint: Option<String>,
    pub seq: i64,
    pub start_ms: u64,
    pub work_deadline_ms: u64,
    pub cleanup_deadline_ms: u64,
    pub dispatch_deadline_ms: u64,
    pub status: ReqStatus,
    pub operation_id: Option<OperationId>,
    pub result: Option<StoredResult>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Succeeded,
    Failed,
    Invalid,
    Unavailable,
    OutcomeUnknown,
    DeadlineExceeded,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Invalid => "invalid",
            Self::Unavailable => "unavailable",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::DeadlineExceeded => "deadline_exceeded",
        }
    }
    pub fn to_pb(self) -> pb::DispatchStatus {
        match self {
            Self::Succeeded => pb::DispatchStatus::Succeeded,
            Self::Failed => pb::DispatchStatus::Failed,
            Self::Invalid => pb::DispatchStatus::Invalid,
            Self::Unavailable => pb::DispatchStatus::Unavailable,
            Self::OutcomeUnknown => pb::DispatchStatus::OutcomeUnknown,
            Self::DeadlineExceeded => pb::DispatchStatus::DeadlineExceeded,
        }
    }
}

/// Final result of a dispatch request, persisted on the request row.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredResult {
    pub status: Status,
    pub operation_id: Option<OperationId>,
    pub outcome: Option<CommandOutcome>,
    pub outcome_known: bool,
    pub message: String,
}

impl StoredResult {
    pub fn to_pb(&self) -> pb::DispatchResult {
        pb::DispatchResult {
            status: self.status.to_pb() as i32,
            operation_id: self.operation_id.map(|o| o.to_string()).unwrap_or_default(),
            outcome: self.outcome.as_ref().map(Into::into),
            outcome_known: self.outcome_known,
            message: self.message.clone(),
        }
    }

    pub fn plain(status: Status, message: impl Into<String>) -> Self {
        Self {
            status,
            operation_id: None,
            outcome: None,
            outcome_known: matches!(
                status,
                Status::Succeeded | Status::Failed | Status::Invalid | Status::Unavailable
            ),
            message: message.into(),
        }
    }

    /// Result for a request whose command reached `outcome`.
    pub fn from_outcome(action: &str, op: OperationId, outcome: &CommandOutcome) -> Self {
        let (status, message) = match &outcome.result {
            Ok(_) => (Status::Succeeded, format!("{action} succeeded")),
            Err(f) => {
                let status = match f.code {
                    FailureCode::BackendUnavailable => Status::Unavailable,
                    FailureCode::InvalidRequest => Status::Invalid,
                    FailureCode::DeadlineExceeded => Status::DeadlineExceeded,
                    _ => Status::Failed,
                };
                (
                    status,
                    format!("{action} failed: {}", failure_text(f.code, &f.message)),
                )
            }
        };
        Self {
            status,
            operation_id: Some(op),
            outcome: Some(outcome.clone()),
            outcome_known: true,
            message,
        }
    }
}

pub fn failure_text(code: FailureCode, message: &str) -> String {
    let msg: String = message
        .chars()
        .filter(|c| !c.is_control())
        .take(1000)
        .collect();
    format!("{code:?}: {msg}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdStatus {
    Pending,
    Accepted,
    Terminal,
    Unknown,
}

impl CmdStatus {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "accepted" => Self::Accepted,
            "terminal" => Self::Terminal,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct CmdRow {
    pub operation_id: OperationId,
    pub orb_id: OrbId,
    pub generation: u64,
    pub action: Action,
    pub command_digest: String,
    pub fingerprint: Option<String>,
    pub status: CmdStatus,
    pub outcome: Option<CommandOutcome>,
    pub submitted_ms: Option<u64>,
    pub work_deadline_ms: u64,
    pub cleanup_deadline_ms: u64,
    pub cancel_requested_ms: Option<u64>,
}

impl CmdRow {
    /// When its work is cancelled, with a spawn or delete queued for the orb that expires
    /// at `waiting_ms`. That job has only the standard budget and would expire behind a
    /// pause saving a project snapshot, so such a pause then gives up what it has beyond
    /// the standard budget, as far as the job needs it.
    pub fn work_due_ms(&self, waiting_ms: Option<u64>) -> u64 {
        /// What is left for the waiting job.
        const LEAVE_MS: u64 = 120_000;
        let extra = JobBudget::SNAPSHOT_PAUSE.work - JobBudget::STANDARD.work;
        match (&self.action, waiting_ms) {
            (
                Action::Pause {
                    publish_snapshot: Some(_),
                },
                Some(waiting_ms),
            ) => self
                .work_deadline_ms
                .saturating_sub(extra.as_millis() as u64)
                .max(waiting_ms.saturating_sub(LEAVE_MS))
                .min(self.work_deadline_ms),
            _ => self.work_deadline_ms,
        }
    }
}

/// Outcome synthesised locally (nothing was executed, or the executor rejected it).
pub fn synthetic_outcome(
    observed: OrbState,
    failure: crate::model::CommandFailure,
) -> CommandOutcome {
    CommandOutcome {
        result: Err(failure),
        observed,
        processes: ProcessDisposition::NotApplicable,
        snapshot: SnapshotDisposition::NotRequested,
    }
}

pub fn is_known(state: &OrbState, want: &StableOrbState) -> bool {
    matches!(state, OrbState::Known { state } if state == want)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pause(snapshot_id: Option<&str>) -> ReqAction {
        ReqAction::Pause {
            snapshot_id: snapshot_id.map(str::to_owned),
        }
    }

    /// Only a pause that saves a project snapshot gets Amp's ten minutes. Every budget
    /// answers before Amp's limit, with cleanup after the work and before the answer.
    #[test]
    fn only_a_snapshot_pause_gets_ten_minutes() {
        let spawn = ReqAction::Spawn {
            image_ref: "i".into(),
            snapshot_id: Some("snap-1".into()),
        };
        for (action, limit_secs) in [
            (pause(Some("snap-1")), 600),
            (pause(None), 300),
            (spawn, 300),
            (ReqAction::Delete, 300),
        ] {
            let b = action.budget();
            assert!(b.work < b.cleanup && b.cleanup < b.dispatch, "{action:?}");
            assert_eq!(b.dispatch.as_secs(), limit_secs - 20, "{action:?}");
        }
    }

    /// Deadlines follow what is left of the client's time, so a client that allows a
    /// snapshot pause only the standard budget still gets its answer in time.
    #[test]
    fn deadlines_end_when_the_client_returns() {
        let now = 1_000_000_000;
        let b = pause(Some("snap-1")).budget();
        let at = |remaining_ms| Deadlines::from_remaining(b, now, remaining_ms);
        assert_eq!(at(580_000), Deadlines::from_start(b, now));
        assert_eq!(at(580_000).work_ms, now + 540_000);
        // A client cannot ask for more than the budget.
        assert_eq!(at(u64::MAX), Deadlines::from_start(b, now));
        let short = at(280_000);
        assert_eq!(short.dispatch_ms, now + 280_000);
        assert_eq!(short.cleanup_ms, now + 270_000);
        assert_eq!(short.work_ms, now + 240_000);
    }

    /// A snapshot pause keeps the standard budget whoever waits, and past it yields only
    /// so late that the waiting job still has two minutes.
    #[test]
    fn a_snapshot_pause_yields_to_a_waiting_job() {
        let start = 1_000_000_000;
        let s = |secs: u64| start + secs * 1000;
        let cmd = |publish: bool, work_deadline_ms| CmdRow {
            operation_id: OperationId::generate(),
            orb_id: OrbId::generate(),
            generation: 1,
            action: Action::Pause {
                publish_snapshot: publish.then(|| crate::model::ProjectSnapshotKey("k".into())),
            },
            command_digest: String::new(),
            fingerprint: None,
            status: CmdStatus::Accepted,
            outcome: None,
            submitted_ms: None,
            work_deadline_ms,
            cleanup_deadline_ms: work_deadline_ms + 30_000,
            cancel_requested_ms: None,
        };
        let pause = cmd(true, s(540));
        assert_eq!(pause.work_due_ms(None), s(540));
        for (job_arrives, due) in [(1, 240), (100, 240), (210, 330), (300, 420), (450, 540)] {
            assert_eq!(
                pause.work_due_ms(Some(s(job_arrives + 240))),
                s(due),
                "{job_arrives}"
            );
        }
        // A client that allows the pause only the standard budget: not cut at once.
        assert_eq!(cmd(true, s(240)).work_due_ms(Some(s(10 + 240))), s(130));
        assert_eq!(cmd(false, s(240)).work_due_ms(Some(s(1))), s(240));
    }
}
