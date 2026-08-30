//! Store-owned execution-admission facade: sealed, fake-harness-only, and not a
//! production provider launch authority. It alone constructs
//! `ExecutionPreparationInput` and calls `prepare_execution`; the service retains
//! the resulting opaque fake-process holder until controlled shutdown.

use core::fmt;

use crate::automation::contracts::{FencingGeneration, LeaseId, Sha256Digest};
use crate::automation::fixed_harness::{FixedHarnessConfig, HarnessBinding};
use crate::automation::fixed_harness_process::{FixedHarnessProcess, FixedHarnessProcessError};
use crate::automation::lease::{ClockSample, LeaseControl};
use crate::automation::policy::EffectivePolicy;

use super::process_journal_types::{
    ExecutionConfigBinding, ExecutionPreparationInput, ExecutionPreparationOutcome,
    ExecutionRequestId, PreparedExecution, ProcessBirthEvidence, ProcessStopDisposition,
    ProtocolVersion, StartingExecution,
};
use super::{CommittedMutation, StoreError};

#[path = "fixed_harness_adapter.rs"]
mod fixed_harness_adapter;

pub(super) struct ExecutionAdmissionToken {
    inner: ExecutionPreparationOutcome,
}

/// Non-secret result of the store-owned fixed-harness admission seam.  The
/// process journal identifiers and provider execution handle remain private to
/// the store and are never returned to the service or CLI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessExecutionStatus {
    Started,
    AlreadyJournaled,
}

/// A live fake-harness session retained by the service after the journal has
/// durably recorded `STARTING`.  The process and journal token are deliberately
/// opaque to callers outside the store; only the store can finalize them.
pub(crate) struct HeldFixedHarness {
    custody: Option<HarnessJournalCustody>,
    process: Option<Box<FixedHarnessProcess>>,
    unresolved_spawn:
        Option<Box<crate::automation::fixed_harness_process::UnresolvedFixedHarnessSpawn>>,
    binding: HarnessBinding,
    cleanup_causes: Vec<StoreError>,
}

enum HarnessJournalCustody {
    Started(StartingExecution),
    PreparedCleanup {
        prepared: PreparedExecution,
        birth: Option<ProcessBirthEvidence>,
        abort_class: super::process_journal::abort::LaunchAbortClass,
    },
    StartingCommitUnknown {
        prepared: PreparedExecution,
        birth: ProcessBirthEvidence,
    },
    /// Exact-child exit and reap are proven, but persisting the terminal launch
    /// abort failed. No live authority remains, so this is recovery-sealed and
    /// may be explicitly disposed while the store is still retained.
    ReapedAbortPending {
        prepared: PreparedExecution,
        abort_class: super::process_journal::abort::LaunchAbortClass,
    },
}

impl fmt::Debug for HeldFixedHarness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldFixedHarness")
            .field("custody", &"<redacted>")
            .field("process", &"<redacted>")
            .field("unresolved_spawn", &"<redacted>")
            .field("binding", &"<redacted>")
            .finish()
    }
}

impl HeldFixedHarness {
    pub(crate) fn is_unresolved_custody(&self) -> bool {
        self.unresolved_spawn.is_some()
            || self
                .process
                .as_ref()
                .is_some_and(|process| !process.reap_is_proven())
            || matches!(
                self.custody,
                Some(
                    HarnessJournalCustody::PreparedCleanup { .. }
                        | HarnessJournalCustody::StartingCommitUnknown { .. }
                )
            )
    }

    pub(crate) fn take_cleanup_causes(&mut self) -> Vec<StoreError> {
        std::mem::take(&mut self.cleanup_causes)
    }

    pub(crate) fn push_cleanup_cause(&mut self, cause: StoreError) {
        self.cleanup_causes.push(cause);
    }
}

/// Result of the fixed-harness admission path.  A replay is intentionally not
/// represented as a launchable token.
pub(crate) enum FixedHarnessAdmission {
    Started(Box<HeldFixedHarness>),
    CleanupPending {
        held: Box<HeldFixedHarness>,
        primary: StoreError,
    },
    AlreadyJournaled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessFinalization {
    Finished,
    RetryUnresolved(StoreError),
    RecoverySealed(StoreError),
}

impl ExecutionAdmissionToken {
    fn new(outcome: ExecutionPreparationOutcome) -> Self {
        Self { inner: outcome }
    }

    pub(super) fn is_prepared(&self) -> bool {
        self.inner.is_prepared()
    }

    pub(super) fn is_already_journaled(&self) -> bool {
        self.inner.is_already_journaled()
    }
}

impl crate::automation::fixed_harness::AdmissionToken for ExecutionAdmissionToken {
    fn state(&self) -> crate::automation::fixed_harness::AdmissionTokenState {
        if self.is_prepared() {
            crate::automation::fixed_harness::AdmissionTokenState::Prepared
        } else {
            crate::automation::fixed_harness::AdmissionTokenState::AlreadyJournaled
        }
    }
}

impl fmt::Debug for ExecutionAdmissionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionAdmissionToken")
            .field("outcome", &"<redacted>")
            .finish()
    }
}

pub(super) struct ExecutionAdmissionEvidence<'a> {
    lease_id: &'a LeaseId,
    expected_row_version: u64,
    fencing_generation: FencingGeneration,
    execution_request_id: &'a ExecutionRequestId,
    effective_policy: &'a EffectivePolicy,
    expected_policy_digest: Sha256Digest,
    clock_sample: &'a ClockSample,
    execution_request_digest: Sha256Digest,
    harness_digest: Sha256Digest,
    config_digest: Sha256Digest,
    protocol_digest: Sha256Digest,
    protocol_version: ProtocolVersion,
}

impl ExecutionAdmissionEvidence<'_> {
    fn validate(&self) -> Result<(), StoreError> {
        if self.expected_row_version == 0 {
            return Err(StoreError::ConcurrentMutation);
        }

        if self.fencing_generation.get() == 0 {
            return Err(StoreError::InvalidRequest);
        }

        if self.clock_sample.service_generation().get() == 0 {
            return Err(StoreError::InvalidRequest);
        }

        let actual_digest = self.effective_policy.digest();
        if actual_digest != self.expected_policy_digest {
            return Err(StoreError::InvalidRequest);
        }

        Ok(())
    }

    fn lease_control(&self) -> LeaseControl<'_> {
        LeaseControl {
            caller_subject: &self.effective_policy.caller_subject,
            tenant_id: &self.effective_policy.tenant_id,
            run_id: &self.effective_policy.run_id,
            role: self.effective_policy.role,
            host_identity: &self.effective_policy.host_identity,
            fencing_generation: self.fencing_generation,
        }
    }

    fn execution_config_binding(&self) -> ExecutionConfigBinding {
        ExecutionConfigBinding::new(
            self.execution_request_digest,
            self.harness_digest,
            self.config_digest,
            self.protocol_digest,
            self.protocol_version.clone(),
        )
    }
}

impl super::ReadyStore {
    /// Poll a retained fixed-harness child without sending a signal. The
    /// service uses this before accepting another request so an unexpected
    /// child exit becomes a durable worker-failed terminal transition instead
    /// of an in-memory `AlreadyJournaled` wedge.
    pub(crate) fn fixed_harness_has_exited(
        held: &mut HeldFixedHarness,
    ) -> Result<bool, StoreError> {
        let process = held.process.as_mut().ok_or(StoreError::InvalidTransition)?;
        process
            .poll_exit()
            .map(|exit| exit.is_some())
            .map_err(|error| match error {
                FixedHarnessProcessError::TerminationUnavailable => {
                    StoreError::TerminationUnavailable
                }
                FixedHarnessProcessError::ObservationUnavailable => {
                    StoreError::ObservationUnavailable
                }
                _ => StoreError::InvalidTransition,
            })
    }

    pub(super) fn admit_execution(
        &mut self,
        evidence: &ExecutionAdmissionEvidence<'_>,
    ) -> Result<CommittedMutation<ExecutionAdmissionToken>, StoreError> {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            return Err(StoreError::UnsupportedPlatform);
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            evidence.validate()?;

            let lease_control = evidence.lease_control();
            let binding = evidence.execution_config_binding();

            let input = ExecutionPreparationInput::new(
                evidence.lease_id,
                evidence.expected_row_version,
                &lease_control,
                evidence.effective_policy,
                evidence.clock_sample,
                evidence.execution_request_id,
                &binding,
            )?;

            self.prepare_execution(&input)
                .map(|mutation| mutation.map_domain_result(ExecutionAdmissionToken::new))
        }
    }

    /// Admit and retain the credential-free fixed fake harness. The returned
    /// session is finalized only by [`Self::finish_fixed_harness`], so a
    /// successful admission corresponds to a live journal/process boundary
    /// rather than a temporary qualification probe.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_fixed_harness_session_authenticated(
        &mut self,
        lease_id: &LeaseId,
        caller: &crate::automation::contracts::CallerSubject,
        host: &crate::automation::contracts::HostIdentity,
        policy: &EffectivePolicy,
        service_generation: crate::automation::lease::ServiceClockGeneration,
        now: &ClockSample,
        execution_request_id: &ExecutionRequestId,
    ) -> Result<FixedHarnessAdmission, StoreError> {
        if service_generation != self.service_clock_generation() {
            return Err(StoreError::ConcurrentMutation);
        }

        let inspection = self.inspect_authenticated(lease_id, caller, host)?;
        if inspection.status != crate::automation::contracts::LeaseStatus::Active
            || inspection.row_version == 0
            || inspection.fencing_generation.is_none()
            || inspection.effective_policy_digest != Some(policy.digest())
        {
            return Err(StoreError::InvalidTransition);
        }

        let fencing_generation = inspection
            .fencing_generation
            .ok_or(StoreError::InvalidTransition)?;
        let request_digest = Sha256Digest::hash(
            format!(
                "ctxlane.fixed-provider-request/v1\\0{}",
                execution_request_id.as_str()
            )
            .into_bytes(),
        );
        let harness = FixedHarnessConfig::fake_provider_v1();
        let config_digest = Sha256Digest::hash(b"ctxlane.fixed-provider-config/v1\\0");
        let protocol_digest = Sha256Digest::hash(b"ctxlane.fixed-provider-protocol/v1\\0");
        let protocol_version = ProtocolVersion::parse("ctxlane.fixed-provider/v1")?;
        let evidence = ExecutionAdmissionEvidence {
            lease_id,
            expected_row_version: inspection.row_version,
            fencing_generation,
            execution_request_id,
            effective_policy: policy,
            expected_policy_digest: policy.digest(),
            clock_sample: now,
            execution_request_digest: request_digest,
            harness_digest: harness.digest(),
            config_digest,
            protocol_digest,
            protocol_version,
        };

        let mutation = self.admit_execution(&evidence)?;
        let admission = mutation
            .into_domain_result()
            .map_err(|_| StoreError::InvalidTransition)?;
        let binding = HarnessBinding::new(
            service_generation,
            fencing_generation,
            policy.digest(),
            request_digest,
        );
        let service_start = self.core.boot_identity.clone();
        let outcome =
            self.launch_fixed_harness(admission, &service_start, now, harness, binding, binding)?;
        match outcome {
            fixed_harness_adapter::FixedHarnessLaunchOutcome::Started(starting, process) => {
                Ok(FixedHarnessAdmission::Started(Box::new(HeldFixedHarness {
                    custody: Some(HarnessJournalCustody::Started(starting)),
                    process: Some(process),
                    unresolved_spawn: None,
                    binding,
                    cleanup_causes: Vec::new(),
                })))
            }
            fixed_harness_adapter::FixedHarnessLaunchOutcome::CleanupPending {
                prepared,
                birth,
                process,
                unresolved_spawn,
                commit_unknown,
                reap_proven,
                abort_class,
                primary,
                cleanup,
                additional,
            } => {
                let mut cleanup_causes = Vec::new();
                if let Some(cleanup) = cleanup {
                    cleanup_causes.push(cleanup);
                }
                if let Some(additional) = additional {
                    cleanup_causes.push(additional);
                }
                let custody = if commit_unknown {
                    HarnessJournalCustody::StartingCommitUnknown {
                        prepared,
                        birth: birth.ok_or(StoreError::IntegrityCheckFailed)?,
                    }
                } else if reap_proven {
                    HarnessJournalCustody::ReapedAbortPending {
                        prepared,
                        abort_class,
                    }
                } else {
                    HarnessJournalCustody::PreparedCleanup {
                        prepared,
                        birth,
                        abort_class,
                    }
                };
                Ok(FixedHarnessAdmission::CleanupPending {
                    held: Box::new(HeldFixedHarness {
                        custody: Some(custody),
                        process,
                        unresolved_spawn,
                        binding,
                        cleanup_causes,
                    }),
                    primary,
                })
            }
            fixed_harness_adapter::FixedHarnessLaunchOutcome::AlreadyJournaled => {
                Ok(FixedHarnessAdmission::AlreadyJournaled)
            }
        }
    }

    pub(crate) fn finalize_fixed_harness(
        &mut self,
        held: &mut HeldFixedHarness,
        now: &ClockSample,
    ) -> FixedHarnessFinalization {
        match self.finish_fixed_harness(held, now) {
            Ok(()) => FixedHarnessFinalization::Finished,
            Err(error) if held.is_unresolved_custody() => {
                FixedHarnessFinalization::RetryUnresolved(error)
            }
            Err(error) => FixedHarnessFinalization::RecoverySealed(error),
        }
    }

    /// Stop and durably finalize one held fake harness.  The exact launch
    /// binding is retained by the opaque token; callers cannot substitute a
    /// different lease, generation, or policy digest.
    pub(crate) fn finish_fixed_harness(
        &mut self,
        held: &mut HeldFixedHarness,
        now: &ClockSample,
    ) -> Result<(), StoreError> {
        match held.custody.as_mut() {
            Some(HarnessJournalCustody::PreparedCleanup { .. }) => {
                return self.finish_prepared_cleanup(held, now);
            }
            Some(HarnessJournalCustody::StartingCommitUnknown { .. }) => {
                return self.finish_uncertain_starting_cleanup(held, now);
            }
            Some(HarnessJournalCustody::ReapedAbortPending { .. }) => {
                return self.finish_reaped_abort_pending(held, now);
            }
            Some(HarnessJournalCustody::Started(_)) => {}
            None => return Err(StoreError::InvalidTransition),
        }
        if let Some(spawn) = held.unresolved_spawn.as_mut() {
            spawn
                .cancel_and_reap()
                .map_err(fixed_harness_adapter::map_process_error)?;
            held.unresolved_spawn = None;
            return Err(StoreError::RecoveryRequired);
        }
        let mut process = held.process.take().ok_or(StoreError::InvalidTransition)?;
        let Some(HarnessJournalCustody::Started(starting)) = held.custody.as_mut() else {
            return Err(StoreError::InvalidTransition);
        };
        let externally_exited = match process.poll_exit() {
            Ok(Some(exit)) => !exit.was_requested(),
            Ok(None) => false,
            Err(error) => {
                held.process = Some(process);
                return Err(fixed_harness_adapter::map_process_error(error));
            }
        };
        let evidence = process.evidence();
        let disposition = if externally_exited {
            ProcessStopDisposition::worker_failed()
        } else {
            ProcessStopDisposition::completed()
        };
        let mut stop = match self.request_stop_starting(starting, &disposition, now) {
            Ok(stop) => stop,
            Err(error) => {
                if let Err(cleanup) = process.cancel() {
                    held.cleanup_causes
                        .push(fixed_harness_adapter::map_process_error(cleanup));
                }
                held.process = Some(process);
                return Err(error);
            }
        };
        // The journaled terminal/STOPPING transition must commit before any
        // external signal. If termination fails, the consumed stop token and
        // live process remain retained for recovery rather than being treated
        // as a successful shutdown.
        let exit = match process.stop(held.binding) {
            Ok(exit) => exit,
            Err(error) => {
                held.process = Some(process);
                return Err(fixed_harness_adapter::map_process_error(error));
            }
        };
        let service_start = self.core.boot_identity.clone();
        let proof =
            match super::process_journal_types::exit::VerifiedProcessExit::from_fixed_harness(
                now,
                &service_start,
                starting,
                &stop,
                evidence,
                exit,
            ) {
                Ok(proof) => proof,
                Err(error) => {
                    held.process = Some(process);
                    return Err(error);
                }
            };
        match self.record_verified_exit(&mut stop, &proof) {
            Ok(_) => {
                held.custody = None;
                held.cleanup_causes.clear();
                Ok(())
            }
            Err(error) => {
                held.process = Some(process);
                Err(error)
            }
        }
    }

    fn finish_prepared_cleanup(
        &mut self,
        held: &mut HeldFixedHarness,
        now: &ClockSample,
    ) -> Result<(), StoreError> {
        let cancellation = if let Some(spawn) = held.unresolved_spawn.as_mut() {
            spawn.cancel_and_reap()
        } else {
            held.process
                .as_mut()
                .ok_or(StoreError::InvalidTransition)?
                .cancel()
                .map(|_| ())
        };
        if let Err(cancel_error) = cancellation {
            let custody = held.custody.take().ok_or(StoreError::InvalidTransition)?;
            let HarnessJournalCustody::PreparedCleanup {
                mut prepared,
                birth,
                abort_class,
            } = custody
            else {
                return Err(StoreError::InvalidTransition);
            };
            let Some(birth) = birth else {
                held.custody = Some(HarnessJournalCustody::PreparedCleanup {
                    prepared,
                    birth: None,
                    abort_class,
                });
                return Err(fixed_harness_adapter::map_process_error(cancel_error));
            };
            match self.ensure_exact_starting(&mut prepared, &birth) {
                Ok(starting) => {
                    held.custody = Some(HarnessJournalCustody::Started(starting));
                    // The exact birth is now durably STARTING. The process is
                    // recovery-sealed even though this cancellation failed.
                    return Err(fixed_harness_adapter::map_process_error(cancel_error));
                }
                Err(error) => {
                    let commit_unknown = !prepared.is_available();
                    held.custody = Some(if commit_unknown {
                        HarnessJournalCustody::StartingCommitUnknown { prepared, birth }
                    } else {
                        HarnessJournalCustody::PreparedCleanup {
                            prepared,
                            birth: Some(birth),
                            abort_class,
                        }
                    });
                    return Err(error);
                }
            }
        }
        let custody = held.custody.take().ok_or(StoreError::InvalidTransition)?;
        let HarnessJournalCustody::PreparedCleanup {
            prepared,
            abort_class,
            ..
        } = custody
        else {
            return Err(StoreError::InvalidTransition);
        };
        held.process = None;
        held.unresolved_spawn = None;
        held.custody = Some(HarnessJournalCustody::ReapedAbortPending {
            prepared,
            abort_class,
        });
        self.finish_reaped_abort_pending(held, now)
    }

    fn finish_reaped_abort_pending(
        &mut self,
        held: &mut HeldFixedHarness,
        now: &ClockSample,
    ) -> Result<(), StoreError> {
        let Some(HarnessJournalCustody::ReapedAbortPending {
            prepared,
            abort_class,
        }) = held.custody.as_mut()
        else {
            return Err(StoreError::InvalidTransition);
        };
        super::request_deadline::compensate(|| {
            self.record_launch_abort(prepared, now, *abort_class)
        })?;
        held.custody = None;
        held.cleanup_causes.clear();
        Ok(())
    }

    fn finish_uncertain_starting_cleanup(
        &mut self,
        held: &mut HeldFixedHarness,
        now: &ClockSample,
    ) -> Result<(), StoreError> {
        let process = held.process.as_mut().ok_or(StoreError::InvalidTransition)?;
        let cancellation = process.cancel();
        let custody = held.custody.take().ok_or(StoreError::InvalidTransition)?;
        let HarnessJournalCustody::StartingCommitUnknown { prepared, birth } = custody else {
            return Err(StoreError::InvalidTransition);
        };
        let mut prepared = prepared;
        if let Err(cancel_error) = cancellation {
            return match self.ensure_exact_starting(&mut prepared, &birth) {
                Ok(starting) => {
                    held.custody = Some(HarnessJournalCustody::Started(starting));
                    Err(fixed_harness_adapter::map_process_error(cancel_error))
                }
                Err(error) => {
                    held.custody =
                        Some(HarnessJournalCustody::StartingCommitUnknown { prepared, birth });
                    Err(error)
                }
            };
        }

        match self.read_back_exact_starting(&prepared, &birth) {
            Ok(None) => {
                prepared.restore_for_exact_starting_reconciliation();
                held.process = None;
                held.custody = Some(HarnessJournalCustody::ReapedAbortPending {
                    prepared,
                    abort_class: super::process_journal::abort::LaunchAbortClass::LaunchFailed,
                });
                self.finish_reaped_abort_pending(held, now)
            }
            Ok(Some(starting)) => {
                held.custody = Some(HarnessJournalCustody::Started(starting));
                self.finish_fixed_harness(held, now)
            }
            Err(error) => {
                held.custody =
                    Some(HarnessJournalCustody::StartingCommitUnknown { prepared, birth });
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::activation_lifecycle_tests::{Fixture, caller, clock, host, stamp};
    #[cfg(target_os = "linux")]
    use super::super::activation_lifecycle_tests::{begin, resolution};
    use super::super::process_journal_types::ExecutionRequestId;
    #[cfg(target_os = "linux")]
    use super::super::{AuthenticatedRequestControl, ReadyStore};
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::automation::contracts::{ClientRequestId, LeaseReasonCode};
    use crate::automation::contracts::{
        FencingGeneration, IsolationClassification, LeaseId, Sha256Digest,
    };
    use crate::automation::lease::{ClockSample, MonotonicMoment, ServiceClockGeneration};
    use crate::automation::policy::{EffectivePolicy, test_support::effective_policy};
    use crate::model::AutomationConcurrencyMode;
    #[cfg(target_os = "linux")]
    use std::time::{Duration, Instant};

    struct TestParts {
        lease_id: LeaseId,
        execution_request_id: ExecutionRequestId,
        policy: EffectivePolicy,
        clock: ClockSample,
    }

    fn parts() -> TestParts {
        let fixture = Fixture::new();
        let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FE9");
        let c = caller();
        let h = host();
        let policy = effective_policy(
            &request,
            &c,
            &h,
            AutomationConcurrencyMode::Exclusive,
            IsolationClassification::CredentialIsolated,
            None,
            [3, 4, 5, 6],
        );
        let lease_id = LeaseId::parse("lease_01ARZ3NDEKTSV4RRFFQ69G5FB0")
            .unwrap_or_else(|_| panic!("test: parse"));
        let execution_request_id =
            ExecutionRequestId::parse("exec-request-1").unwrap_or_else(|_| panic!("test: parse"));
        let clock = ClockSample::new(
            stamp("2026-08-22T10:00:04Z"),
            MonotonicMoment::from_nanoseconds(102),
            ServiceClockGeneration::from_value(1),
        );
        TestParts {
            lease_id,
            execution_request_id,
            policy,
            clock,
        }
    }

    fn evidence(
        parts: &TestParts,
        row: u64,
        expected_policy_digest: Sha256Digest,
    ) -> ExecutionAdmissionEvidence<'_> {
        ExecutionAdmissionEvidence {
            lease_id: &parts.lease_id,
            expected_row_version: row,
            fencing_generation: FencingGeneration::from_value(1)
                .unwrap_or_else(|_| panic!("test: generation")),
            execution_request_id: &parts.execution_request_id,
            effective_policy: &parts.policy,
            expected_policy_digest,
            clock_sample: &parts.clock,
            execution_request_digest: Sha256Digest::hash(b"request"),
            harness_digest: Sha256Digest::hash(b"harness"),
            config_digest: Sha256Digest::hash(b"config"),
            protocol_digest: Sha256Digest::hash(b"protocol"),
            protocol_version: ProtocolVersion::parse("v1")
                .unwrap_or_else(|_| panic!("test: parse")),
        }
    }

    #[test]
    fn zero_row_version_is_concurrent_mutation() {
        let parts = parts();
        let evidence = evidence(&parts, 0, parts.policy.digest());
        assert_eq!(evidence.validate(), Err(StoreError::ConcurrentMutation));
    }

    #[test]
    fn zero_fencing_generation_cannot_be_created() {
        assert!(FencingGeneration::from_value(0).is_err());
    }

    #[test]
    fn zero_service_generation_is_invalid_request() {
        let p = parts();
        let bad_clock = ClockSample::new(
            p.clock.wall().clone(),
            p.clock.monotonic(),
            ServiceClockGeneration::from_value(0),
        );
        let bad_evidence = ExecutionAdmissionEvidence {
            lease_id: &p.lease_id,
            expected_row_version: 1,
            fencing_generation: FencingGeneration::from_value(1)
                .unwrap_or_else(|_| panic!("test: generation")),
            execution_request_id: &p.execution_request_id,
            effective_policy: &p.policy,
            expected_policy_digest: p.policy.digest(),
            clock_sample: &bad_clock,
            execution_request_digest: Sha256Digest::hash(b"request"),
            harness_digest: Sha256Digest::hash(b"harness"),
            config_digest: Sha256Digest::hash(b"config"),
            protocol_digest: Sha256Digest::hash(b"protocol"),
            protocol_version: ProtocolVersion::parse("v1")
                .unwrap_or_else(|_| panic!("test: parse")),
        };
        assert_eq!(bad_evidence.validate(), Err(StoreError::InvalidRequest));
    }

    #[test]
    fn wrong_expected_policy_digest_is_invalid_request() {
        let parts = parts();
        let evidence = evidence(&parts, 1, Sha256Digest::hash(b"wrong"));
        assert_eq!(evidence.validate(), Err(StoreError::InvalidRequest));
    }

    #[test]
    fn valid_policy_digest_passes_validation() {
        let parts = parts();
        let evidence = evidence(&parts, 1, parts.policy.digest());
        assert_eq!(evidence.validate(), Ok(()));
    }

    #[test]
    fn reaped_abort_persistence_failure_is_recovery_sealed_not_retry_unresolved() {
        let fixture = Fixture::new();
        let mut store = fixture.ready();
        let prepared = PreparedExecution::new(
            "lease_0000000000000000000000000Z".to_owned(),
            "session_missing_abort_graph".to_owned(),
            "process_missing_abort_graph".to_owned(),
            "request-missing-abort-graph".to_owned(),
            1,
        );
        let binding = HarnessBinding::new(
            store.service_clock_generation(),
            FencingGeneration::from_value(1).unwrap_or_else(|_| panic!("fencing generation")),
            Sha256Digest::hash(b"policy"),
            Sha256Digest::hash(b"request"),
        );
        let mut held = HeldFixedHarness {
            custody: Some(HarnessJournalCustody::ReapedAbortPending {
                prepared,
                abort_class: super::super::process_journal::abort::LaunchAbortClass::LaunchFailed,
            }),
            process: None,
            unresolved_spawn: None,
            binding,
            cleanup_causes: Vec::new(),
        };
        let now = clock(&store, "2026-08-22T10:00:04Z", 102);
        assert!(matches!(
            store.finalize_fixed_harness(&mut held, &now),
            FixedHarnessFinalization::RecoverySealed(StoreError::ConcurrentMutation)
        ));
        assert!(!held.is_unresolved_custody());
    }

    #[cfg(target_os = "linux")]
    fn terminal_holder(
        fixture: &Fixture,
        request_id: &str,
        revoke: bool,
    ) -> (ReadyStore, LeaseId, Box<HeldFixedHarness>) {
        let mut store = fixture.ready();
        let request = fixture.request(request_id);
        let authenticated_caller = caller();
        let authenticated_host = host();
        let (lease_id, requested_version) = begin(&mut store, &request, 100);
        let policy = effective_policy(
            &request,
            &authenticated_caller,
            &authenticated_host,
            AutomationConcurrencyMode::Exclusive,
            IsolationClassification::CredentialIsolated,
            None,
            [3, 4, 5, 6],
        );
        let request_control = AuthenticatedRequestControl::new(
            &lease_id,
            requested_version,
            &authenticated_caller,
            &authenticated_host,
        );
        store
            .activate_requested(
                &request_control,
                &policy,
                resolution('1', IsolationClassification::CredentialIsolated),
                &clock(&store, "2026-08-22T10:00:03Z", 101),
            )
            .unwrap_or_else(|error| panic!("activate: {error:?}"));

        let execution_request_id = ExecutionRequestId::parse(if revoke {
            "exec-terminal-revoke"
        } else {
            "exec-terminal-close"
        })
        .unwrap_or_else(|error| panic!("execution request ID: {error}"));
        let service_generation = store.service_clock_generation();
        let held = match store
            .admit_fixed_harness_session_authenticated(
                &lease_id,
                &authenticated_caller,
                &authenticated_host,
                &policy,
                service_generation,
                &clock(&store, "2026-08-22T10:00:04Z", 102),
                &execution_request_id,
            )
            .unwrap_or_else(|error| panic!("admit fixed harness: {error:?}"))
        {
            FixedHarnessAdmission::Started(held) => held,
            FixedHarnessAdmission::AlreadyJournaled => {
                panic!("fresh fixture unexpectedly replayed fixed harness admission")
            }
            FixedHarnessAdmission::CleanupPending { .. } => {
                panic!("healthy fixture unexpectedly required cleanup custody")
            }
        };

        let active_response = store
            .authenticated_response_for_lifecycle(
                &lease_id,
                &authenticated_caller,
                &authenticated_host,
            )
            .unwrap_or_else(|error| panic!("active response: {error:?}"));
        let client_request_id: ClientRequestId = if revoke {
            "req_01ARZ3NDEKTSV4RRFFQ69G5FBR"
        } else {
            "req_01ARZ3NDEKTSV4RRFFQ69G5FC"
        }
        .parse()
        .unwrap_or_else(|error| panic!("lifecycle request ID: {error}"));
        if revoke {
            store
                .revoke_authenticated_lifecycle_bound(
                    &client_request_id,
                    &lease_id,
                    &authenticated_caller,
                    &authenticated_host,
                    &active_response,
                    &clock(&store, "2026-08-22T10:00:05Z", 103),
                )
                .unwrap_or_else(|error| panic!("revoke lifecycle: {error:?}"));
        } else {
            store
                .close_authenticated_lifecycle_bound(
                    &client_request_id,
                    &lease_id,
                    &authenticated_caller,
                    &authenticated_host,
                    LeaseReasonCode::Completed,
                    &active_response,
                    &clock(&store, "2026-08-22T10:00:05Z", 103),
                )
                .unwrap_or_else(|error| panic!("close lifecycle: {error:?}"));
        }

        (store, lease_id, held)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn expiry_immediately_before_spawn_launches_nothing_and_aborts_the_journal() {
        let fixture = Fixture::new();
        let mut store = fixture.ready();
        let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FEB");
        let authenticated_caller = caller();
        let authenticated_host = host();
        let (lease_id, requested_version) = begin(&mut store, &request, 100);
        let policy = effective_policy(
            &request,
            &authenticated_caller,
            &authenticated_host,
            AutomationConcurrencyMode::Exclusive,
            IsolationClassification::CredentialIsolated,
            None,
            [3, 4, 5, 6],
        );
        let control = super::super::AuthenticatedRequestControl::new(
            &lease_id,
            requested_version,
            &authenticated_caller,
            &authenticated_host,
        );
        store
            .activate_requested(
                &control,
                &policy,
                resolution('1', IsolationClassification::CredentialIsolated),
                &clock(&store, "2026-08-22T10:00:03Z", 101),
            )
            .unwrap_or_else(|error| panic!("activate: {error:?}"));

        let guard = store
            .install_request_deadline(Instant::now() + Duration::from_millis(250))
            .unwrap_or_else(|error| panic!("install deadline: {error:?}"));
        super::super::test_pause_before_process_spawn_for(Duration::from_millis(500));
        let execution_request_id = ExecutionRequestId::parse("exec-expired-before-spawn")
            .unwrap_or_else(|error| panic!("execution request id: {error}"));
        let generation = store.service_clock_generation();
        assert!(matches!(
            store.admit_fixed_harness_session_authenticated(
                &lease_id,
                &authenticated_caller,
                &authenticated_host,
                &policy,
                generation,
                &clock(&store, "2026-08-22T10:00:04Z", 102),
                &execution_request_id,
            ),
            Err(StoreError::RequestDeadlineExceeded)
        ));
        assert_eq!(
            store
                .clear_request_deadline(&guard)
                .unwrap_or_else(|error| panic!("clear deadline: {error:?}")),
            super::super::RequestDeadlineOutcome::ExpiredBeforeEffect
        );

        let (lease_status, process_state, session_state): (String, String, String) = store
            .test_connection()
            .query_row(
                "SELECT l.status, p.state, s.state
                 FROM leases l
                 JOIN lease_processes p ON p.lease_id = l.lease_id
                 JOIN lease_sessions s ON s.lease_id = l.lease_id
                 WHERE l.lease_id = ?1",
                [lease_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap_or_else(|error| panic!("aborted graph: {error}"));
        assert_eq!(lease_status, "REVOKED");
        assert_eq!(process_state, "EXITED");
        assert_eq!(session_state, "CLOSED");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn close_with_held_child_finishes_terminal_process_and_releases_capacity() {
        let fixture = Fixture::new();
        let (mut store, lease_id, mut held) =
            terminal_holder(&fixture, "01ARZ3NDEKTSV4RRFFQ69G5FEC", false);

        store
            .finish_fixed_harness(&mut held, &clock(&store, "2026-08-22T10:00:06Z", 104))
            .unwrap_or_else(|error| panic!("finish terminal close: {error:?}"));

        let (lease_status, session_state, process_state, held_capacity): (
            String,
            String,
            String,
            i64,
        ) = store
            .test_connection()
            .query_row(
                "SELECT l.status, s.state, p.state,
                            (SELECT COUNT(*) FROM capacity_reservations r
                             WHERE r.lease_id = l.lease_id AND r.state = 'HELD')
                     FROM leases l
                     JOIN lease_sessions s ON s.lease_id = l.lease_id
                     JOIN lease_processes p ON p.lease_id = l.lease_id
                     WHERE l.lease_id = ?1",
                [lease_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap_or_else(|error| panic!("terminal close graph: {error}"));
        assert_eq!(lease_status, "CLOSED");
        assert_eq!(session_state, "CLOSED");
        assert_eq!(process_state, "EXITED");
        assert_eq!(held_capacity, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn terminal_revoke_cleanup_failure_retains_child_holder() {
        let fixture = Fixture::new();
        let (mut store, lease_id, mut held) =
            terminal_holder(&fixture, "01ARZ3NDEKTSV4RRFFQ69G5FED", true);
        let binding = held.binding;
        held.binding = HarnessBinding::new(
            binding.service_generation(),
            binding.fencing_generation(),
            Sha256Digest::hash(b"wrong-policy"),
            binding.execution_request_digest(),
        );

        let result =
            store.finish_fixed_harness(&mut held, &clock(&store, "2026-08-22T10:00:06Z", 104));
        assert_eq!(result, Err(StoreError::InvalidRequest));
        assert!(
            matches!(held.custody, Some(HarnessJournalCustody::Started(_))),
            "stop token must remain retained"
        );
        assert!(
            held.process.is_some(),
            "live child holder must remain retained"
        );

        let (lease_status, process_state): (String, String) = store
            .test_connection()
            .query_row(
                "SELECT l.status, p.state
                 FROM leases l JOIN lease_processes p ON p.lease_id = l.lease_id
                 WHERE l.lease_id = ?1",
                [lease_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap_or_else(|error| panic!("failed cleanup graph: {error}"));
        assert_eq!(lease_status, "REVOKED");
        assert_eq!(process_state, "STOPPING");
    }

    #[test]
    fn already_journaled_token_redacts_debug() {
        let token = ExecutionAdmissionToken::new(ExecutionPreparationOutcome::AlreadyJournaled);
        assert!(token.is_already_journaled());
        assert!(!token.is_prepared());
        let debug_str = format!("{token:?}");
        assert_eq!(
            debug_str,
            r#"ExecutionAdmissionToken { outcome: "<redacted>" }"#
        );
        assert!(!debug_str.contains("lease_01ARZ3NDEKTSV4RRFFQ69G5FB0"));
        assert!(!debug_str.contains("/tmp/secret"));
    }
}
