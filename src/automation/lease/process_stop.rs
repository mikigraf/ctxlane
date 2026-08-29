use super::{ClockSample, Lease, LeaseDomainError};
use crate::automation::contracts::LeaseReasonCode;
use crate::automation::contracts::LeaseStatus;

impl Lease {
    pub(crate) fn apply_process_stop(
        &mut self,
        reason: LeaseReasonCode,
        is_close: bool,
        now: &ClockSample,
    ) -> Result<(), LeaseDomainError> {
        if is_close {
            if !matches!(
                reason,
                LeaseReasonCode::Completed | LeaseReasonCode::WorkerFailed
            ) {
                return Err(LeaseDomainError::InvalidReason {
                    status: LeaseStatus::Closed,
                    reason,
                });
            }
        } else if !matches!(
            reason,
            LeaseReasonCode::PolicyRevoked
                | LeaseReasonCode::PrincipalMismatch
                | LeaseReasonCode::HeartbeatLost
                | LeaseReasonCode::GenerationSuperseded
                | LeaseReasonCode::ServiceRecovery
        ) {
            return Err(LeaseDomainError::InvalidReason {
                status: LeaseStatus::Revoked,
                reason,
            });
        }

        let deadline_expired = self.enforce_deadlines(now)?;

        if deadline_expired {
            return Ok(());
        }

        if is_close {
            self.require_active_or_renewing(LeaseStatus::Closed)?;
        } else if !matches!(
            self.status(),
            LeaseStatus::Active | LeaseStatus::Renewing | LeaseStatus::Error
        ) {
            return Err(LeaseDomainError::LeaseNotActive);
        }

        let authority = self
            .state
            .authority()
            .cloned()
            .ok_or(LeaseDomainError::LeaseNotActive)?;

        if is_close {
            self.state = super::LeaseState::Closed { authority, reason };
        } else {
            self.state = super::LeaseState::Revoked { authority, reason };
        }

        Ok(())
    }
}
