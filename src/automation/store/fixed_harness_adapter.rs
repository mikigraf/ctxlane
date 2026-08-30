//! Store-owned bridge from one-shot execution admission to the fixed harness.
//!
//! This remains a child of `execution_admission` so it can borrow the private
//! `PreparedExecution` without making that token public to service or MCP.
//! The process is started before `record_starting`; every evidence or database
//! failure is routed through checked cancellation and retained opaque custody
//! when reap or journal outcome remains uncertain.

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
    CleanupPending {
        prepared: PreparedExecution,
        birth: Option<ProcessBirthEvidence>,
        process: Option<Box<fixed_harness_process::FixedHarnessProcess>>,
        unresolved_spawn: Option<Box<fixed_harness_process::UnresolvedFixedHarnessSpawn>>,
        commit_unknown: bool,
        reap_proven: bool,
        abort_class: LaunchAbortClass,
        primary: StoreError,
        cleanup: Option<StoreError>,
        additional: Option<StoreError>,
    },
    AlreadyJournaled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PostSpawnCleanupDecision {
    AbortPrepared,
    RetainAsStarting,
    RetainDraining,
}

fn decide_post_spawn_cleanup(
    prepared_available: bool,
    reap_proven: bool,
    exact_starting_proven: bool,
) -> PostSpawnCleanupDecision {
    if reap_proven && prepared_available {
        PostSpawnCleanupDecision::AbortPrepared
    } else if exact_starting_proven {
        PostSpawnCleanupDecision::RetainAsStarting
    } else {
        PostSpawnCleanupDecision::RetainDraining
    }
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
        admission: ExecutionAdmissionToken,
        service_start: &ServiceStartEvidence,
        now: &ClockSample,
        config: FixedHarnessConfig,
        requested: HarnessBinding,
        current: HarnessBinding,
    ) -> Result<FixedHarnessLaunchOutcome, StoreError> {
        let mut prepared = match admission.inner {
            super::super::process_journal_types::ExecutionPreparationOutcome::Prepared(
                prepared,
            ) => prepared,
            super::super::process_journal_types::ExecutionPreparationOutcome::AlreadyJournaled => {
                return Ok(FixedHarnessLaunchOutcome::AlreadyJournaled);
            }
        };

        let token = PreparedToken(&prepared);
        let process = match fixed_harness_process::launch(token, config, requested, current) {
            Ok(process) => process,
            Err(fixed_harness_process::FixedHarnessLaunchFailure::BeforeSpawn(error)) => {
                let mapped = map_process_error(error);
                return self.resolve_no_live_prepared_failure(
                    prepared,
                    now,
                    LaunchAbortClass::NeverStarted,
                    mapped,
                );
            }
            Err(fixed_harness_process::FixedHarnessLaunchFailure::AfterSpawnReaped(error)) => {
                let mapped = map_process_error(error);
                return self.resolve_no_live_prepared_failure(
                    prepared,
                    now,
                    LaunchAbortClass::LaunchFailed,
                    mapped,
                );
            }
            Err(fixed_harness_process::FixedHarnessLaunchFailure::AfterSpawnUnresolved {
                custody,
                primary,
                cleanup,
            }) => {
                let converted = custody
                    .evidence()
                    .map(|evidence| birth_evidence(evidence, service_start))
                    .transpose();
                let (birth, additional) = match converted {
                    Ok(birth) => (birth, None),
                    Err(error) => (None, Some(error)),
                };
                return Ok(FixedHarnessLaunchOutcome::CleanupPending {
                    prepared,
                    birth,
                    process: None,
                    unresolved_spawn: Some(custody),
                    commit_unknown: false,
                    reap_proven: false,
                    abort_class: LaunchAbortClass::LaunchFailed,
                    primary: map_process_error(primary),
                    cleanup: Some(map_process_error(cleanup)),
                    additional,
                });
            }
        };

        let birth = match birth_evidence(process.evidence(), service_start) {
            Ok(birth) => birth,
            Err(error) => {
                return self.cleanup_post_spawn_failure(
                    prepared,
                    None,
                    process,
                    now,
                    LaunchAbortClass::LaunchFailed,
                    error,
                );
            }
        };

        match self.record_starting(&mut prepared, &birth) {
            Ok(starting) => Ok(FixedHarnessLaunchOutcome::Started(
                starting,
                Box::new(process),
            )),
            Err(error) => self.cleanup_post_spawn_failure(
                prepared,
                Some(birth),
                process,
                now,
                LaunchAbortClass::LaunchFailed,
                error,
            ),
        }
    }

    fn cleanup_post_spawn_failure(
        &mut self,
        prepared: PreparedExecution,
        birth: Option<ProcessBirthEvidence>,
        mut process: fixed_harness_process::FixedHarnessProcess,
        now: &ClockSample,
        abort_class: LaunchAbortClass,
        primary: StoreError,
    ) -> Result<FixedHarnessLaunchOutcome, StoreError> {
        let commit_unknown = !prepared.is_available();
        let cancellation = process.cancel();
        match decide_post_spawn_cleanup(!commit_unknown, cancellation.is_ok(), false) {
            PostSpawnCleanupDecision::AbortPrepared => {
                self.resolve_no_live_prepared_failure(prepared, now, abort_class, primary)
            }
            PostSpawnCleanupDecision::RetainDraining => {
                Ok(FixedHarnessLaunchOutcome::CleanupPending {
                    prepared,
                    birth,
                    process: Some(Box::new(process)),
                    unresolved_spawn: None,
                    commit_unknown,
                    reap_proven: cancellation.is_ok(),
                    abort_class,
                    primary,
                    cleanup: cancellation.err().map(map_process_error),
                    additional: None,
                })
            }
            PostSpawnCleanupDecision::RetainAsStarting => Err(StoreError::InvalidTransition),
        }
    }

    fn resolve_no_live_prepared_failure(
        &mut self,
        mut prepared: PreparedExecution,
        now: &ClockSample,
        class: LaunchAbortClass,
        original: StoreError,
    ) -> Result<FixedHarnessLaunchOutcome, StoreError> {
        match super::super::request_deadline::compensate(|| {
            self.record_launch_abort(&mut prepared, now, class)
        }) {
            Ok(()) => Err(original),
            Err(abort_error) => Ok(FixedHarnessLaunchOutcome::CleanupPending {
                prepared,
                birth: None,
                process: None,
                unresolved_spawn: None,
                commit_unknown: false,
                reap_proven: true,
                abort_class: class,
                primary: StoreError::RecoveryRequired,
                cleanup: Some(original),
                additional: Some(abort_error),
            }),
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
        FixedHarnessProcessError::TerminationUnavailable => StoreError::TerminationUnavailable,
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
            StoreError::TerminationUnavailable
        );
    }

    #[test]
    fn cleanup_decision_never_aborts_an_uncertain_starting_commit() {
        assert_eq!(
            decide_post_spawn_cleanup(false, true, false),
            PostSpawnCleanupDecision::RetainDraining
        );
        assert_eq!(
            decide_post_spawn_cleanup(false, false, true),
            PostSpawnCleanupDecision::RetainAsStarting
        );
        assert_eq!(
            decide_post_spawn_cleanup(false, false, false),
            PostSpawnCleanupDecision::RetainDraining
        );
    }

    #[test]
    fn cleanup_decision_aborts_only_definitely_prepared_after_reap() {
        assert_eq!(
            decide_post_spawn_cleanup(true, true, false),
            PostSpawnCleanupDecision::AbortPrepared
        );
        assert_eq!(
            decide_post_spawn_cleanup(true, false, false),
            PostSpawnCleanupDecision::RetainDraining
        );
    }

    #[test]
    fn already_journaled_adapter_returns_without_process_launch() {
        let fixture = Fixture::new();
        let mut store = fixture.ready();
        let admission = ExecutionAdmissionToken::new(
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
            admission,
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
