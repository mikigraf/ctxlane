// Signatures intentionally mirror the supported typestate API even though an
// unsupported target can never construct either private store value.
#![allow(clippy::unused_self)]

use crate::{
    automation::{
        contracts::{
            CallerSubject, HostIdentity, IdentityLeaseRequest, LeaseId, LeaseReasonCode,
            UtcTimestamp,
        },
        lease::{ClockSample, LeaseControl, LeaseResolution, ServiceClockGeneration},
        policy::EffectivePolicy,
    },
    config::AppPaths,
    model::InstallationUid,
};

use super::{
    AuthenticatedRequestControl, BeginAcquireResult, CapacityReleaseResult, CommittedMutation,
    PruneResult, RecoveryMutationResult, RecoveryPage, RecoveryPageRequest, ServiceStartEvidence,
    StoreError,
};

pub(crate) struct RecoveringStore {
    _private: (),
}
pub(crate) struct ReadyStore {
    _private: (),
}

impl RecoveringStore {
    pub(crate) fn open(
        _paths: &AppPaths,
        _installation_uid: &InstallationUid,
        _now: &UtcTimestamp,
        _evidence: ServiceStartEvidence,
    ) -> Result<Self, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    #[must_use]
    pub(crate) const fn service_clock_generation(&self) -> ServiceClockGeneration {
        ServiceClockGeneration::from_value(0)
    }

    pub(crate) fn into_ready(self, _now: &UtcTimestamp) -> Result<ReadyStore, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn recovery_candidates(
        &self,
        _page: &RecoveryPageRequest,
    ) -> Result<RecoveryPage, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn recovered_profile_fences(&self) -> Vec<crate::model::ProfileUid> {
        Vec::new()
    }

    pub(crate) fn clear_orphan_profile_fence(
        &mut self,
        _profile_uid: &crate::model::ProfileUid,
    ) -> Result<bool, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn terminalize_prior_generation(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _now: &UtcTimestamp,
    ) -> Result<RecoveryMutationResult, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn record_process_recovery_proof(
        &mut self,
        _proof: &super::process_journal_types::recovery::RecoveryInspectionProof,
    ) -> Result<super::process_journal_types::recovery::CommittedProcessRecovery, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
}

impl ReadyStore {
    pub(crate) const fn health_projection(&self) -> super::ReadyStoreHealth {
        super::ReadyStoreHealth {
            store_available: false,
            recovery_complete: false,
        }
    }

    pub(crate) fn fixed_harness_has_exited(
        _held: &mut super::HeldFixedHarness,
    ) -> Result<bool, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_fixed_harness_authenticated(
        &mut self,
        _lease_id: &LeaseId,
        _caller: &CallerSubject,
        _host: &HostIdentity,
        _policy: &EffectivePolicy,
        _service_generation: ServiceClockGeneration,
        _now: &ClockSample,
        _execution_request_id: &super::ExecutionRequestId,
    ) -> Result<super::FixedHarnessExecutionStatus, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_fixed_harness_session_authenticated(
        &mut self,
        _lease_id: &LeaseId,
        _caller: &CallerSubject,
        _host: &HostIdentity,
        _policy: &EffectivePolicy,
        _service_generation: ServiceClockGeneration,
        _now: &ClockSample,
        _execution_request_id: &super::ExecutionRequestId,
    ) -> Result<super::FixedHarnessAdmission, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn finish_fixed_harness(
        &mut self,
        _held: &mut super::HeldFixedHarness,
        _now: &ClockSample,
    ) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn finalize_fixed_harness(
        &mut self,
        _held: &mut super::HeldFixedHarness,
        _now: &ClockSample,
    ) -> super::FixedHarnessFinalization {
        super::FixedHarnessFinalization::RecoverySealed(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn replay_acquire_before_authorization(
        &mut self,
        _request: &crate::automation::contracts::IdentityLeaseRequest,
        _caller: &crate::automation::contracts::CallerSubject,
        _host: &crate::automation::contracts::HostIdentity,
    ) -> Result<Option<crate::automation::contracts::IdentityLeaseResponse>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    #[must_use]
    pub(crate) const fn service_clock_generation(&self) -> ServiceClockGeneration {
        ServiceClockGeneration::from_value(0)
    }

    pub(crate) fn begin_acquire(
        &mut self,
        _request: &IdentityLeaseRequest,
        _caller: &CallerSubject,
        _host: &HostIdentity,
        _issuance_clock: &ClockSample,
    ) -> Result<BeginAcquireResult, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn inspect_authenticated(
        &mut self,
        _lease_id: &LeaseId,
        _caller: &CallerSubject,
        _host: &HostIdentity,
    ) -> Result<super::LeaseInspection, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn authenticated_request_for_lifecycle(
        &mut self,
        _lease_id: &LeaseId,
        _caller: &CallerSubject,
        _host: &HostIdentity,
    ) -> Result<IdentityLeaseRequest, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn refuse_requested(
        &mut self,
        _control: &AuthenticatedRequestControl<'_>,
        _refusal: super::lifecycle_types::NonCapacityRefusal,
        _now: &UtcTimestamp,
    ) -> Result<CommittedMutation<()>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn activate_requested(
        &mut self,
        _control: &AuthenticatedRequestControl<'_>,
        _policy: &EffectivePolicy,
        _resolution: LeaseResolution,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<()>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn begin_renewal(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _control: &LeaseControl<'_>,
        _policy: &EffectivePolicy,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<crate::automation::contracts::FencingGeneration>, StoreError>
    {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn acknowledge_renewal(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _control: &LeaseControl<'_>,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<()>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn close_lease(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _control: &LeaseControl<'_>,
        _reason: LeaseReasonCode,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<()>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn revoke_authenticated(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _control: &LeaseControl<'_>,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<()>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn revoke_by_service(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _reason: LeaseReasonCode,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<()>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn mark_error(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _reason: LeaseReasonCode,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<()>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn enforce_expiration(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<bool>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn release_terminal_capacity(
        &mut self,
        _lease_id: &LeaseId,
        _expected_row_version: u64,
        _now: &UtcTimestamp,
    ) -> Result<CapacityReleaseResult, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn retry_profile_fence_cleanup(
        &mut self,
        _profile_uid: &crate::model::ProfileUid,
    ) -> Result<bool, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn prune_retained(
        &mut self,
        _now: &UtcTimestamp,
    ) -> Result<PruneResult, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn prepare_execution(
        &mut self,
        _input: &super::process_journal_types::ExecutionPreparationInput<'_>,
    ) -> Result<
        CommittedMutation<super::process_journal_types::ExecutionPreparationOutcome>,
        StoreError,
    > {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn record_starting(
        &mut self,
        _prepared: &mut super::process_journal_types::PreparedExecution,
        _evidence: &super::process_journal_types::ProcessBirthEvidence,
    ) -> Result<super::process_journal_types::StartingExecution, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn record_running(
        &mut self,
        _starting: &mut super::process_journal_types::StartingExecution,
        _control: &LeaseControl<'_>,
        _current_policy: &EffectivePolicy,
        _handshake: &super::process_journal_types::HarnessHandshakeEvidence,
        _now: &ClockSample,
    ) -> Result<CommittedMutation<super::process_journal_types::RunningExecution>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn record_heartbeat(
        &mut self,
        _running: &mut super::process_journal_types::RunningExecution,
        _evidence: &super::process_journal_types::HarnessHeartbeatEvidence,
        _now: &ClockSample,
    ) -> Result<super::process_journal_types::HeartbeatOutcome, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn request_stop_starting(
        &mut self,
        _token: &mut super::process_journal_types::StartingExecution,
        _disposition: &super::process_journal_types::ProcessStopDisposition,
        _now: &ClockSample,
    ) -> Result<super::process_journal_types::CommittedStop, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn request_stop_running(
        &mut self,
        _token: &mut super::process_journal_types::RunningExecution,
        _disposition: &super::process_journal_types::ProcessStopDisposition,
        _now: &ClockSample,
    ) -> Result<super::process_journal_types::CommittedStop, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(in crate::automation::store) fn record_verified_exit(
        &mut self,
        _stop: &mut super::process_journal_types::CommittedStop,
        _proof: &super::process_journal_types::exit::VerifiedProcessExit,
    ) -> Result<super::process_journal_types::exit::CommittedProcessExit, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn unsupported_open_does_not_touch_the_filesystem() {
        let temporary = TempDir::new().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let untouched = temporary.path().join("must-not-exist");
        let paths = AppPaths::for_root(untouched.clone());
        let installation =
            InstallationUid::generate().unwrap_or_else(|error| panic!("installation uid: {error}"));
        let now = "2026-08-22T10:00:00Z"
            .parse::<UtcTimestamp>()
            .unwrap_or_else(|error| panic!("timestamp: {error:?}"));

        assert!(matches!(
            RecoveringStore::open(
                &paths,
                &installation,
                &now,
                ServiceStartEvidence::test_fixture()
            ),
            Err(StoreError::UnsupportedPlatform)
        ));
        assert!(!untouched.exists());
    }
}
