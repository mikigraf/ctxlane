//! Opt-in durable storage for the automation lease service.
//!
//! Merely constructing or using ordinary metadata paths does not open this
//! store. The automation directory and database are touched only by
//! [`RecoveringStore::open`].

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod acquire_failure_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod acquire_race_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod activation;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod activation_failure_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod activation_lifecycle_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod capacity;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod capacity_dimension_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod control_precedence_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod execution_admission;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod fence;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod fence_contention_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod global_audit_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod guard_classification_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod ids;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod legacy_capacity_matrix_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod lifecycle;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod lifecycle_journal;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod lifecycle_projection;
mod lifecycle_types;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod load;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod load_parse;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod migrations;
mod operator;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod ownership;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_exit_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_heartbeat_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod process_journal;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_journal_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_journal_type_tests;
mod process_journal_types;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod process_recovery_mutation;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_recovery_mutation_failure_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_recovery_mutation_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_running_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_starting_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod process_stop_tests;
mod records;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod recovery;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod recovery_adapter;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod recovery_contention_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod recovery_failure_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod recovery_mutation;
mod recovery_types;
mod request_deadline;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use request_deadline::RequestDeadlineGuard;
pub(crate) use request_deadline::RequestDeadlineOutcome;
pub(crate) use request_deadline::{
    check_external_effect as check_request_deadline_before_effect,
    compensate as compensate_expired_request,
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use request_deadline::{
    test_pause_before_process_spawn, test_pause_before_process_spawn_for,
};
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod retained_history_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod retention;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod retention_failure_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod retention_gate_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod reviewer_separation_tests;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod security;
mod service_start;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod sqlite;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod test_support;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod unsupported;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod v4_process_integrity_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod v4_session_integrity_tests;

pub(crate) use records::BeginAcquireResult;
// Kept available on unsupported targets so the sealed service seam is source-compatible.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use execution_admission::{
    FixedHarnessAdmission, FixedHarnessFinalization, HeldFixedHarness,
};
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessExecutionStatus {
    Started,
    AlreadyJournaled,
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[derive(Debug)]
pub(crate) struct HeldFixedHarness {
    cleanup_causes: Vec<StoreError>,
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl HeldFixedHarness {
    pub(crate) const fn is_unresolved_custody(&self) -> bool {
        false
    }

    pub(crate) fn take_cleanup_causes(&mut self) -> Vec<StoreError> {
        std::mem::take(&mut self.cleanup_causes)
    }

    pub(crate) fn push_cleanup_cause(&mut self, cause: StoreError) {
        self.cleanup_causes.push(cause);
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) enum FixedHarnessAdmission {
    Started(Box<HeldFixedHarness>),
    CleanupPending {
        held: Box<HeldFixedHarness>,
        primary: StoreError,
    },
    AlreadyJournaled,
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixedHarnessFinalization {
    Finished,
    RetryUnresolved(StoreError),
    RecoverySealed(StoreError),
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unused_imports)]
pub(crate) use lifecycle_journal::{
    LifecycleOperation, LifecycleOperationAdmission, LifecycleOperationBinding,
    LifecycleOperationReceipt, LifecycleOperationReservation,
};
pub(crate) use lifecycle_types::LeaseInspection;
#[allow(unused_imports)]
pub(crate) use lifecycle_types::{
    AuthenticatedLifecycleContext, AuthenticatedRequestControl, CapacityReleaseResult,
    CommittedMutation, PruneResult,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use operator::OperatorLeaseDiagnostics;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) use operator::OperatorLeaseDiagnostics;
#[allow(unused_imports)]
pub(crate) use process_journal_types::{ExecutionRequestId, ProtocolVersion};
#[allow(unused_imports)]
pub(crate) use records::PersistedAcquireOutcome;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unused_imports)]
pub(crate) use recovery_adapter::ProcessRecoveryAction;
#[allow(unused_imports)]
pub(crate) use recovery_types::{
    RecoveryCursor, RecoveryMutationResult, RecoveryPage, RecoveryPageRequest,
};
pub(crate) use service_start::ServiceStartEvidence;
use thiserror::Error;

use crate::automation::contracts::{
    AutomationError, AutomationErrorCode, AutomationErrorSchema, AutomationOperation,
    ClientRequestId, LeaseId, RefusalCode, UtcTimestamp,
};

/// Redacted, stable failure categories for the automation store boundary.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum StoreError {
    #[error("automation lease storage is unsupported on this platform")]
    UnsupportedPlatform,
    #[error("the automation lease service is already running")]
    ServiceBusy,
    #[error("automation storage permissions or ownership are unsafe")]
    UnsafeStorage,
    #[error("the automation lease database is unavailable")]
    DatabaseUnavailable,
    #[error("the automation lease database identity is invalid")]
    DatabaseIdentityMismatch,
    #[error("the automation lease database belongs to another installation")]
    InstallationMismatch,
    #[error("the automation lease database schema is newer than this build")]
    UnsupportedSchema,
    #[error("the automation lease database migration identity is invalid")]
    MigrationChecksumMismatch,
    #[error("the automation lease database failed an integrity check")]
    IntegrityCheckFailed,
    #[error("automation lease recovery is required before serving requests")]
    RecoveryRequired,
    #[error("the absolute request deadline expired")]
    RequestDeadlineExceeded,
    #[error("the fixed harness process could not be spawned")]
    SpawnUnavailable,
    #[error("the fixed harness process could not be observed")]
    ObservationUnavailable,
    #[error("the exact fixed harness process could not be terminated and reaped")]
    TerminationUnavailable,
    #[error("the automation lease request is invalid")]
    InvalidRequest,
    #[error("the client request ID was already used for different authority")]
    IdempotencyConflict,
    #[error("operating-system randomness is unavailable")]
    EntropyUnavailable,
    #[error("could not allocate a unique automation identifier")]
    IdentifierCollision,
    #[error("the persisted lease cannot make that transition")]
    InvalidTransition,
    #[error("the persisted lease does not exist")]
    LeaseNotFound,
    #[error("the persisted lease changed concurrently")]
    ConcurrentMutation,
    #[error("the automation service boot identity is invalid")]
    InvalidBootIdentity,
}

/// Capability-free state that the authenticated service-health projection may
/// safely report without exposing store rows, handles, or authority material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReadyStoreHealth {
    pub(crate) store_available: bool,
    pub(crate) recovery_complete: bool,
}

impl ReadyStore {
    /// Refuse a requested lease through the sealed store boundary without
    /// exposing the store's capacity-refusal guard to service composition.
    /// Capacity is intentionally excluded: it must be recounted atomically by
    /// `activate_requested`, never supplied as an external refusal.
    pub(crate) fn refuse_requested_with_code(
        &mut self,
        control: &AuthenticatedRequestControl<'_>,
        refusal: RefusalCode,
        now: &UtcTimestamp,
    ) -> Result<CommittedMutation<()>, StoreError> {
        let refusal = lifecycle_types::NonCapacityRefusal::from_evaluation(refusal)
            .ok_or(StoreError::InvalidRequest)?;
        self.refuse_requested(control, refusal, now)
    }

    /// Store-owned activation entry point for the authenticated service
    /// composition.  The underlying mutation remains sealed inside `store`.
    pub(crate) fn activate_requested_with_policy(
        &mut self,
        control: &AuthenticatedRequestControl<'_>,
        policy: &crate::automation::policy::EffectivePolicy,
        resolution: crate::automation::lease::LeaseResolution,
        now: &crate::automation::lease::ClockSample,
    ) -> Result<CommittedMutation<()>, StoreError> {
        let mutation = self.activate_requested(control, policy, resolution, now)?;
        if matches!(
            mutation.domain_result(),
            Err(crate::automation::lease::LeaseDomainError::PolicyBindingMismatch)
        ) {
            let row_version = mutation
                .committed_row_version()
                .ok_or(StoreError::IntegrityCheckFailed)?;
            let current = AuthenticatedRequestControl::new(
                control.lease_id(),
                row_version,
                control.caller_subject(),
                control.host_identity(),
            );
            return self.refuse_requested_with_code(
                &current,
                RefusalCode::ProfileNotReady,
                now.wall(),
            );
        }
        Ok(mutation)
    }
}

impl StoreError {
    pub(crate) fn acquire_automation_error(
        self,
        client_request_id: Option<ClientRequestId>,
    ) -> AutomationError {
        automation_error(
            self,
            AutomationOperation::LeaseAcquire,
            client_request_id,
            None,
        )
    }

    pub(crate) fn renew_automation_error(
        self,
        client_request_id: Option<ClientRequestId>,
        lease_id: &LeaseId,
    ) -> AutomationError {
        automation_error(
            self,
            AutomationOperation::LeaseRenew,
            client_request_id,
            Some(lease_id),
        )
    }

    pub(crate) fn inspect_automation_error(
        self,
        client_request_id: Option<ClientRequestId>,
        lease_id: &LeaseId,
    ) -> AutomationError {
        automation_error(
            self,
            AutomationOperation::LeaseInspect,
            client_request_id,
            Some(lease_id),
        )
    }

    pub(crate) fn revoke_automation_error(
        self,
        client_request_id: Option<ClientRequestId>,
        lease_id: &LeaseId,
    ) -> AutomationError {
        automation_error(
            self,
            AutomationOperation::LeaseRevoke,
            client_request_id,
            Some(lease_id),
        )
    }

    pub(crate) fn close_automation_error(
        self,
        client_request_id: Option<ClientRequestId>,
        lease_id: &LeaseId,
    ) -> AutomationError {
        automation_error(
            self,
            AutomationOperation::LeaseClose,
            client_request_id,
            Some(lease_id),
        )
    }
}

fn automation_error(
    error: StoreError,
    operation: AutomationOperation,
    client_request_id: Option<ClientRequestId>,
    syntactic_lease_id: Option<&LeaseId>,
) -> AutomationError {
    let code = match error {
        StoreError::UnsupportedPlatform => AutomationErrorCode::UnsupportedPlatform,
        StoreError::ServiceBusy | StoreError::RecoveryRequired => {
            AutomationErrorCode::ServiceRecovering
        }
        StoreError::DatabaseUnavailable | StoreError::ConcurrentMutation => {
            AutomationErrorCode::StoreUnavailable
        }
        StoreError::UnsupportedSchema => AutomationErrorCode::UnsupportedSchema,
        StoreError::InvalidRequest => AutomationErrorCode::InvalidRequest,
        StoreError::LeaseNotFound if operation == AutomationOperation::LeaseInspect => {
            AutomationErrorCode::LeaseNotFound
        }
        StoreError::LeaseNotFound => AutomationErrorCode::CallerUnauthorized,
        StoreError::IdempotencyConflict if operation == AutomationOperation::LeaseAcquire => {
            AutomationErrorCode::IdempotencyConflict
        }
        StoreError::InvalidTransition
            if matches!(
                operation,
                AutomationOperation::LeaseRenew
                    | AutomationOperation::LeaseRevoke
                    | AutomationOperation::LeaseClose
            ) =>
        {
            AutomationErrorCode::LeaseNotActive
        }
        StoreError::DatabaseIdentityMismatch
        | StoreError::InstallationMismatch
        | StoreError::MigrationChecksumMismatch
        | StoreError::IntegrityCheckFailed
        | StoreError::UnsafeStorage
        | StoreError::EntropyUnavailable
        | StoreError::IdentifierCollision
        | StoreError::IdempotencyConflict
        | StoreError::InvalidTransition
        | StoreError::InvalidBootIdentity
        | StoreError::RequestDeadlineExceeded
        | StoreError::SpawnUnavailable
        | StoreError::ObservationUnavailable
        | StoreError::TerminationUnavailable => AutomationErrorCode::InternalError,
    };
    let mut projected = AutomationError {
        schema: AutomationErrorSchema,
        operation,
        code,
        client_request_id,
        lease_id: syntactic_lease_id.cloned(),
    };
    if projected.validate().is_err() {
        projected.lease_id = None;
    }
    debug_assert!(projected.validate().is_ok());
    projected
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unused_imports)]
pub(crate) use sqlite::{ReadyStore, RecoveringStore};
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[allow(unused_imports)]
pub(crate) use unsupported::{ReadyStore, RecoveringStore};

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod audit_recovery_tests;
#[cfg(test)]
mod error_projection_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod lifecycle_binding_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod lifecycle_failure_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod lifecycle_mutation_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod lifecycle_projection_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod load_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod migration_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod mutation_oracle_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod policy_binding_store_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod recovery_tests;
#[cfg(test)]
mod retention_rule_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod retention_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod retention_v4_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod security_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod semantic_refusal_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod service_error_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod v4_migration_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod v4_process_recovery_proof_negative_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod v4_process_recovery_proof_tests;
