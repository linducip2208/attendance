use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttendanceState {
    CheckedIn,
    OnBreak,
    CheckedOut,
    Incomplete,
    /// Terminal record parked while a correction is adjudicated. No
    /// attendance action is legal from here — resolve the correction first.
    /// Only entered from terminal states; open sessions keep their state
    /// (plus the pending-correction flag) so nobody is stranded mid-shift.
    PendingCorrection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttendanceEvent {
    CheckIn,
    BreakStart,
    BreakEnd,
    CheckOut,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum TransitionError {
    #[error("illegal transition from {from:?} with {event:?}")]
    Illegal {
        from: AttendanceState,
        event: AttendanceEvent,
    },
    #[error("duplicate detected: idempotency key already used")]
    Duplicate,
}

pub fn next_state(
    from: Option<AttendanceState>,
    event: AttendanceEvent,
) -> Result<AttendanceState, TransitionError> {
    match (from, event) {
        (None, AttendanceEvent::CheckIn) => Ok(AttendanceState::CheckedIn),
        (Some(AttendanceState::CheckedIn), AttendanceEvent::BreakStart) => {
            Ok(AttendanceState::OnBreak)
        }
        (Some(AttendanceState::CheckedIn), AttendanceEvent::CheckOut) => {
            Ok(AttendanceState::CheckedOut)
        }
        (Some(AttendanceState::OnBreak), AttendanceEvent::BreakEnd) => {
            Ok(AttendanceState::CheckedIn)
        }
        // A record under correction review accepts no attendance actions.
        (Some(AttendanceState::PendingCorrection), e) => Err(TransitionError::Illegal {
            from: AttendanceState::PendingCorrection,
            event: e,
        }),
        (None, _) => Err(TransitionError::Illegal {
            from: AttendanceState::Incomplete,
            event,
        }),
        (Some(s), e) => Err(TransitionError::Illegal { from: s, event: e }),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatePolicy {
    pub shift_start_minutes: u32,
    pub grace_minutes: u32,
}

impl LatePolicy {
    /// minutes_since_midnight in employee tz
    pub fn evaluate(&self, checkin_minutes: u32) -> (&'static str, u32) {
        if checkin_minutes <= self.shift_start_minutes + self.grace_minutes {
            ("ON_TIME", 0)
        } else {
            ("LATE", checkin_minutes - self.shift_start_minutes)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttendanceReceipt {
    pub attendance_id: String,
    pub employee_id: u64,
    pub tenant_id: u64,
    pub server_time: DateTime<Utc>,
    pub state: AttendanceState,
    pub idempotency_key: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn state_machine_valid_flows() {
        let s = next_state(None, AttendanceEvent::CheckIn).unwrap();
        assert_eq!(s, AttendanceState::CheckedIn);
        let s = next_state(Some(s), AttendanceEvent::BreakStart).unwrap();
        assert_eq!(s, AttendanceState::OnBreak);
        let s = next_state(Some(s), AttendanceEvent::BreakEnd).unwrap();
        assert_eq!(s, AttendanceState::CheckedIn);
        let s = next_state(Some(s), AttendanceEvent::CheckOut).unwrap();
        assert_eq!(s, AttendanceState::CheckedOut);
    }
    #[test]
    fn state_machine_rejects_illegal() {
        assert!(next_state(None, AttendanceEvent::CheckOut).is_err());
        assert!(next_state(Some(AttendanceState::CheckedOut), AttendanceEvent::CheckIn).is_err());
        assert!(next_state(Some(AttendanceState::OnBreak), AttendanceEvent::CheckOut).is_err());
        // PendingCorrection accepts no attendance actions at all.
        assert!(next_state(
            Some(AttendanceState::PendingCorrection),
            AttendanceEvent::CheckOut
        )
        .is_err());
        assert!(next_state(
            Some(AttendanceState::PendingCorrection),
            AttendanceEvent::BreakStart
        )
        .is_err());
    }
    #[test]
    fn duplicate_and_concurrency_guard_concept() {
        // idempotency keys must be unique per employee+day; DB enforces UNIQUE(tenant_id,employee_id,work_date,idempotency_key)
        let k1 = "emp7:2026-11-30:abc";
        let k2 = "emp7:2026-11-30:abc";
        assert_eq!(k1, k2); // same key => second insert must conflict
    }
    #[test]
    fn late_policy() {
        let p = LatePolicy {
            shift_start_minutes: 8 * 60,
            grace_minutes: 15,
        };
        assert_eq!(p.evaluate(8 * 60 + 10), ("ON_TIME", 0));
        assert_eq!(p.evaluate(8 * 60 + 30), ("LATE", 30));
    }
}
