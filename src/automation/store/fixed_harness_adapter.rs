//! Store-owned bridge from one-shot execution admission to the fixed harness.
//!
//! This remains a child of `execution_admission` so it can borrow the private
//! `PreparedExecution` without making that token public to service or MCP.
//! The process is started before `record_starting`; every evidence or database
//! failure then cancels and drops the child, leaving no launch authority alive.

use crate::automation::{
    fixed_harness::{AdmissionToken, AdmissionTokenState, FixedHarnessConfig, HarnessBinding},
    fixed_harness_process::{self, FixedHarnessProcessError, ProcessJournalEvidence},
    lease::ClockSample,
};

use super::super::process_journal::abort::LaunchAbortClass;
use super::super::process_journal_types::{
    PreparedExecution, ProcessBirthEvidence, StartingExecution,
};
use super::super::{ReadyStore, ServiceStartEvidence, StoreError};
use super::ExecutionAdmissionToken;

/// Result of the store-owned bridge. Replay is explicit and never launches.
pub(super) enum FixedHarnessLaunchOutcome {
    Started(
        StartingExecution,
        Box<fixed_harness_process::FixedHarnessProcess>,
    ),
    AlreadyJournaled,
}

/// A borrowed prepared token lets the process boundary enforce the same
/// `Prepared`/`AlreadyJournaled` gate while the store retains the one-shot
/// `PreparedExecution` for `record_starting`.
struct PreparedToken<'a>(&'a PreparedExecution);

impl AdmissionToken for PreparedToken<'_> {
    fn state(&self) -> AdmissionTokenState {
        AdmissionTokenState::Prepared
    }
}

impl ReadyStore {
    /// Launch the fixed harness only from a prepared store token, record its
    /// birth under the exact prepared CAS, and cancel the child on every
    /// post-spawn failure. `AlreadyJournaled` is returned without spawning.
    pub(super) fn launch_fixed_harness(
        &mut self,
        admission: &mut ExecutionAdmissionToken,
        service_start: &ServiceStartEvidence,
        now: &ClockSample,
        config: FixedHarnessConfig,
        requested: HarnessBinding,
        current: HarnessBinding,
    ) -> Result<FixedHarnessLaunchOutcome, StoreError> {
        let prepared = match &mut admission.inner {
            super::super::process_journal_types::ExecutionPreparationOutcome::Prepared(
                prepared,
            ) => prepared,
            super::super::process_journal_types::ExecutionPreparationOutcome::AlreadyJournaled => {
                return Ok(FixedHarnessLaunchOutcome::AlreadyJournaled);
            }
        };

        let token = PreparedToken(&*prepared);
        let process = match fixed_harness_process::launch(token, config, requested, current) {
            Ok(process) => process,
            Err(error) => {
                let mapped = map_process_error(error);
                return Err(self.abort_after_failure(
                    prepared,
                    now,
                    LaunchAbortClass::NeverStarted,
                    mapped,
                ));
            }
        };

        let birth = match birth_evidence(process.evidence(), service_start) {
            Ok(birth) => birth,
            Err(error) => {
                let _ = cancel_after_failure(process, error);
                return Err(self.abort_after_failure(
                    prepared,
                    now,
                    LaunchAbortClass::LaunchFailed,
                    error,
                ));
            }
        };

        match self.record_starting(prepared, &birth) {
            Ok(starting) => Ok(FixedHarnessLaunchOutcome::Started(
                starting,
                Box::new(process),
            )),
            Err(error) => {
                let _ = cancel_after_failure(process, error);
                Err(self.abort_after_failure(prepared, now, LaunchAbortClass::LaunchFailed, error))
            }
        }
    }

    fn abort_after_failure(
        &mut self,
        prepared: &mut PreparedExecution,
        now: &ClockSample,
        class: LaunchAbortClass,
        original: StoreError,
    ) -> StoreError {
        match super::super::request_deadline::compensate(|| {
            self.record_launch_abort(prepared, now, class)
        }) {
            Ok(()) => original,
            Err(_) => StoreError::RecoveryRequired,
        }
    }
}

fn birth_evidence(
    evidence: ProcessJournalEvidence,
    service_start: &ServiceStartEvidence,
) -> Result<ProcessBirthEvidence, StoreError> {
    ProcessBirthEvidence::new(
        evidence.pid(),
        service_start,
        evidence.start_ticks(),
        evidence.executable_digest(),
        evidence.executable_device(),
        evidence.executable_inode(),
        evidence.cgroup_digest(),
    )
}

fn cancel_after_failure(
    mut process: fixed_harness_process::FixedHarnessProcess,
    error: StoreError,
) -> StoreError {
    // `Drop` retries kill/wait if the first cancellation encounters an OS
    // error. The original store error remains the stable public diagnosis.
    let _ = process.cancel();
    error
}

pub(super) fn map_process_error(error: FixedHarnessProcessError) -> StoreError {
    match error {
        FixedHarnessProcessError::UnsupportedPlatform => StoreError::UnsupportedPlatform,
        FixedHarnessProcessError::Replay => StoreError::IdempotencyConflict,
        FixedHarnessProcessError::InvalidBinding
        | FixedHarnessProcessError::StaleGeneration
        | FixedHarnessProcessError::PolicyMismatch
        | FixedHarnessProcessError::RequestBindingMismatch => StoreError::InvalidRequest,
        FixedHarnessProcessError::SpawnUnavailable => StoreError::SpawnUnavailable,
        FixedHarnessProcessError::ObservationUnavailable => StoreError::ObservationUnavailable,
        FixedHarnessProcessError::RequestDeadlineExceeded => StoreError::RequestDeadlineExceeded,
        FixedHarnessProcessError::TerminationUnavailable => StoreError::DatabaseUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::contracts::{FencingGeneration, Sha256Digest};
    use crate::automation::fixed_harness::FixedHarnessConfig;
    use crate::automation::store::activation_lifecycle_tests::{Fixture, clock};

    #[test]
    fn process_failures_project_to_stable_store_errors() {
        assert_eq!(
            map_process_error(FixedHarnessProcessError::Replay),
            StoreError::IdempotencyConflict
        );
        assert_eq!(
            map_process_error(FixedHarnessProcessError::StaleGeneration),
            StoreError::InvalidRequest
        );
        assert_eq!(
            map_process_error(FixedHarnessProcessError::ObservationUnavailable),
            StoreError::ObservationUnavailable
        );
        assert_eq!(
            map_process_error(FixedHarnessProcessError::SpawnUnavailable),
            StoreError::SpawnUnavailable
        );
        assert_eq!(
            map_process_error(FixedHarnessProcessError::TerminationUnavailable),
            StoreError::DatabaseUnavailable
        );
    }

    #[test]
    fn already_journaled_adapter_returns_without_process_launch() {
        let fixture = Fixture::new();
        let mut store = fixture.ready();
        let mut admission = ExecutionAdmissionToken::new(
            super::super::super::process_journal_types::ExecutionPreparationOutcome::AlreadyJournaled,
        );
        let generation = store.service_clock_generation();
        let binding = HarnessBinding::new(
            generation,
            FencingGeneration::from_value(1).unwrap_or_else(|_| panic!("valid fencing generation")),
            Sha256Digest::hash(b"policy"),
            Sha256Digest::hash(b"request"),
        );
        let result = store.launch_fixed_harness(
            &mut admission,
            &ServiceStartEvidence::test_fixture(),
            &clock(&store, "2026-08-22T10:00:05Z", 103),
            FixedHarnessConfig::fake_provider_v1(),
            binding,
            binding,
        );
        assert!(matches!(
            result,
            Ok(FixedHarnessLaunchOutcome::AlreadyJournaled)
        ));
    }
}
