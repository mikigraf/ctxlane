use rusqlite::{OptionalExtension, Transaction, TransactionBehavior};

use crate::automation::contracts::{
    AutomationOperation, IdentityLeaseResponse, LeaseId, LeaseStatus,
};
use crate::automation::lease::{Lease, LeaseDomainError};
use crate::config::ProfileAutomationResourceMode;
use crate::model::AutomationConcurrencyMode;

use super::StoreError;
use super::ids::{AUDIT_PREFIX, COLLISION_RETRIES, PROCESS_PREFIX, SESSION_PREFIX, random_id};
use super::load::LoadedLease;
use super::process_journal_types::ExecutionConfigBinding;
use super::{CommittedMutation, capacity, lifecycle, lifecycle_types, load, load_parse, ownership};

#[path = "process_journal/persist.rs"]
pub(super) mod persist;

#[path = "process_journal/starting.rs"]
pub(super) mod starting;

#[path = "process_journal/abort.rs"]
pub(super) mod abort;

#[path = "process_journal/running.rs"]
pub(super) mod running;

#[path = "process_journal/heartbeat.rs"]
pub(super) mod heartbeat;

#[path = "process_journal/stop.rs"]
pub(super) mod stop;

#[path = "process_journal/exit.rs"]
pub(super) mod exit;

#[allow(clippy::struct_field_names)]
// audit_id, session_id, process_id names disambiguate audit/session/process — safety-critical
pub(super) struct CandidateIds {
    pub(super) audit_id: String,
    pub(super) session_id: String,
    pub(super) process_id: String,
}

pub(super) struct ExistingLeaseProcess {
    lease_id: String,
    execution_request_digest: String,
    harness_digest: String,
    config_digest: String,
    protocol_version: String,
    protocol_digest: String,
    session_action: String,
}

impl ExistingLeaseProcess {
    pub(super) fn lease_id_matches(&self, lease_id: &LeaseId) -> bool {
        self.lease_id == lease_id.as_str()
    }

    pub(super) fn all_digests_match(&self, binding: &ExecutionConfigBinding) -> bool {
        self.execution_request_digest == binding.execution_request_digest().to_string()
            && self.harness_digest == binding.harness_digest().to_string()
            && self.config_digest == binding.config_digest().to_string()
            && self.protocol_version == binding.protocol_version().as_str()
            && self.protocol_digest == binding.protocol_digest().to_string()
    }

    pub(super) fn session_action_is_create(&self) -> bool {
        self.session_action == "CREATE"
    }
}

pub(super) fn query_lease_process_by_request(
    transaction: &Transaction<'_>,
    execution_request_id: &str,
) -> Result<Option<ExistingLeaseProcess>, StoreError> {
    let row = transaction
        .query_row(
            "SELECT lease_id, execution_request_digest, harness_digest,
                    config_digest, protocol_version, protocol_digest, session_action
             FROM lease_processes
             WHERE execution_request_id = ?1 AND record_format_version = 2",
            [execution_request_id],
            |row| {
                Ok(ExistingLeaseProcess {
                    lease_id: row.get(0)?,
                    execution_request_digest: row.get(1)?,
                    harness_digest: row.get(2)?,
                    config_digest: row.get(3)?,
                    protocol_version: row.get(4)?,
                    protocol_digest: row.get(5)?,
                    session_action: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    Ok(row)
}

pub(super) fn generate_candidate_ids() -> Result<Vec<CandidateIds>, StoreError> {
    let mut candidates = Vec::with_capacity(COLLISION_RETRIES);
    for _ in 0..COLLISION_RETRIES {
        let audit_id = random_id(AUDIT_PREFIX).map_err(|()| StoreError::EntropyUnavailable)?;
        let session_id = random_id(SESSION_PREFIX).map_err(|()| StoreError::EntropyUnavailable)?;
        let process_id = random_id(PROCESS_PREFIX).map_err(|()| StoreError::EntropyUnavailable)?;
        candidates.push(CandidateIds {
            audit_id,
            session_id,
            process_id,
        });
    }
    Ok(candidates)
}

fn identity_response_from_loaded(
    loaded: &LoadedLease,
) -> Result<IdentityLeaseResponse, StoreError> {
    loaded
        .lease
        .identity_response()
        .map_err(|_| StoreError::IntegrityCheckFailed)
}

impl super::ReadyStore {
    pub(in crate::automation::store) fn prepare_execution(
        &mut self,
        input: &super::process_journal_types::ExecutionPreparationInput<'_>,
    ) -> Result<
        CommittedMutation<super::process_journal_types::ExecutionPreparationOutcome>,
        StoreError,
    > {
        let lease_id = input.lease_id();
        let control = input.lease_control();
        let expected_row_version = input.expected_row_version();
        let clock_sample = input.clock_sample();

        let first = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if !ownership::caller_matches(&first, lease_id, control.caller_subject)? {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(CommittedMutation::authentication_denied(
                AutomationOperation::ExecutionStart,
            ));
        }

        let Some(loaded) = load::lease_by_id(&first, lease_id.as_str())? else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(CommittedMutation::authentication_denied(
                AutomationOperation::ExecutionStart,
            ));
        };

        let execution_request_id = input.execution_request_id().as_str();
        let existing = query_lease_process_by_request(&first, execution_request_id)?;

        if let Some(existing_process) = existing {
            if existing_process.lease_id_matches(lease_id)
                && existing_process.all_digests_match(input.execution_config_binding())
                && existing_process.session_action_is_create()
            {
                first
                    .commit()
                    .map_err(|_| StoreError::DatabaseUnavailable)?;
                if self.core.has_cleanup_deferred() {
                    return Err(StoreError::RecoveryRequired);
                }
                let response = identity_response_from_loaded(&loaded)?;
                return Ok(CommittedMutation::new(
                    AutomationOperation::ExecutionStart,
                    response,
                    loaded.row_version,
                    Ok(super::process_journal_types::ExecutionPreparationOutcome::AlreadyJournaled),
                ));
            }
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::IdempotencyConflict);
        }

        if expected_row_version == 0 || loaded.row_version != expected_row_version {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        if loaded.origin_generation != self.core.service_generation {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        if !matches!(loaded.recovery_state, load_parse::RecoveryState::None) {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if loaded.quarantined {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if !matches!(loaded.lease.status(), LeaseStatus::Active) {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        let binding_error = loaded.lease.validate_control_binding(control).err();

        let mut disposable = Lease::restore(loaded.snapshot.clone())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let _ = disposable.authorize_launch(control, input.effective_policy(), clock_sample);
        let requires_guards = matches!(
            disposable.status(),
            LeaseStatus::Active | LeaseStatus::Renewing | LeaseStatus::Error
        );

        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if self.core.has_cleanup_deferred() {
            if let Some(err) = binding_error {
                let response = identity_response_from_loaded(&loaded)?;
                return Ok(CommittedMutation::new(
                    AutomationOperation::ExecutionStart,
                    response,
                    loaded.row_version,
                    Err(err),
                ));
            }
            return Err(StoreError::RecoveryRequired);
        }

        let mode_mismatch = if requires_guards {
            let held_mode = self
                .core
                .validate_lease_authority_guards(lease_id, &loaded.snapshot)?;
            let expected_mode = match input.effective_policy().concurrency_mode() {
                AutomationConcurrencyMode::Exclusive => ProfileAutomationResourceMode::Exclusive,
                AutomationConcurrencyMode::Shared => ProfileAutomationResourceMode::Shared,
            };
            held_mode != expected_mode
        } else {
            false
        };

        if self.core.has_cleanup_deferred() {
            if let Some(err) = binding_error {
                let response = identity_response_from_loaded(&loaded)?;
                return Ok(CommittedMutation::new(
                    AutomationOperation::ExecutionStart,
                    response,
                    loaded.row_version,
                    Err(err),
                ));
            }
            return Err(StoreError::RecoveryRequired);
        }

        let candidates = generate_candidate_ids()?;

        let second = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if !ownership::caller_matches(&second, lease_id, control.caller_subject)? {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(CommittedMutation::authentication_denied(
                AutomationOperation::ExecutionStart,
            ));
        }

        let Some(mut loaded) = load::lease_by_id(&second, lease_id.as_str())? else {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(CommittedMutation::authentication_denied(
                AutomationOperation::ExecutionStart,
            ));
        };

        let profile_uid = identity_response_from_loaded(&loaded)?.profile_uid.clone();

        let existing = query_lease_process_by_request(&second, execution_request_id)?;

        if let Some(existing_process) = existing {
            if existing_process.lease_id_matches(lease_id)
                && existing_process.all_digests_match(input.execution_config_binding())
                && existing_process.session_action_is_create()
            {
                second
                    .commit()
                    .map_err(|_| StoreError::DatabaseUnavailable)?;
                if self.core.has_cleanup_deferred() {
                    return Err(StoreError::RecoveryRequired);
                }
                let response = identity_response_from_loaded(&loaded)?;
                return Ok(CommittedMutation::new(
                    AutomationOperation::ExecutionStart,
                    response,
                    loaded.row_version,
                    Ok(super::process_journal_types::ExecutionPreparationOutcome::AlreadyJournaled),
                ));
            }
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::IdempotencyConflict);
        }

        if expected_row_version == 0 || loaded.row_version != expected_row_version {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        if loaded.origin_generation != self.core.service_generation {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        if !matches!(loaded.recovery_state, load_parse::RecoveryState::None) {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if loaded.quarantined {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if !matches!(loaded.lease.status(), LeaseStatus::Active) {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        let gen_value = i64::try_from(self.core.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let boot_id: Option<String> = second
            .query_row(
                "SELECT boot_identity FROM service_generations
                 WHERE service_generation = ?1 AND start_outcome = 'READY'",
                [gen_value],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some(boot_id) = boot_id else {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
        };

        if boot_id != self.core.boot_identity.canonical() {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
        }

        let prior_status = loaded.lease.status();

        let auth_result = if mode_mismatch {
            let control_result = loaded.lease.validate_control_binding(control);
            let deadline_result = loaded.lease.enforce_deadlines(clock_sample);
            if let Err(err) = control_result {
                Err(err)
            } else if let Err(err) = deadline_result {
                Err(err)
            } else {
                Err(LeaseDomainError::PolicyBindingMismatch)
            }
        } else {
            loaded
                .lease
                .authorize_launch(control, input.effective_policy(), clock_sample)
        };

        let (after_snapshot, execution_handle) = match auth_result {
            Ok(execution_handle) => {
                let after_snapshot = loaded.lease.snapshot();
                (after_snapshot, execution_handle)
            }
            Err(domain_error) => {
                let after_snapshot = loaded.lease.snapshot();
                let after_status = loaded.lease.status();
                let became_term = !lifecycle_types::terminal_status(prior_status)
                    && lifecycle_types::terminal_status(after_status);
                let persisted_row_version = lifecycle::persist::persist(
                    &second,
                    &loaded,
                    &after_snapshot,
                    clock_sample.wall(),
                    lifecycle::persist::AuditActor::Service,
                    self.core.service_generation,
                )?;
                if became_term {
                    capacity::release_if_resolved(
                        &second,
                        after_snapshot.lease_id(),
                        clock_sample.wall(),
                    )?;
                }
                second.commit().map_err(|_| {
                    self.core.durability_uncertain = true;
                    self.core.latch_profile_cleanup(profile_uid.clone());
                    StoreError::DatabaseUnavailable
                })?;
                let response = identity_response_from_loaded(&loaded)?;
                let mut committed = CommittedMutation::new(
                    AutomationOperation::ExecutionStart,
                    response,
                    persisted_row_version,
                    Err(domain_error),
                );
                if became_term
                    && let Err(error) = self
                        .core
                        .post_terminal_cleanup(after_snapshot.lease_id(), &profile_uid)
                {
                    self.core.latch_cleanup_failure(profile_uid, error);
                    committed.mark_cleanup_deferred();
                }
                return Ok(committed);
            }
        };

        let lease_session_exists: bool = second
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM lease_sessions WHERE lease_id = ?1)",
                [lease_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let lease_process_exists: bool = second
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM lease_processes WHERE lease_id = ?1)",
                [lease_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if lease_session_exists || lease_process_exists {
            let persisted_row_version = lifecycle::persist::persist(
                &second,
                &loaded,
                &after_snapshot,
                clock_sample.wall(),
                lifecycle::persist::AuditActor::Service,
                self.core.service_generation,
            )?;
            second.commit().map_err(|_| {
                self.core.durability_uncertain = true;
                self.core.latch_profile_cleanup(profile_uid.clone());
                StoreError::DatabaseUnavailable
            })?;
            let response = identity_response_from_loaded(&loaded)?;
            return Ok(CommittedMutation::new(
                AutomationOperation::ExecutionStart,
                response,
                persisted_row_version,
                Err(LeaseDomainError::SessionLimitReached),
            ));
        }

        let chosen = persist::choose_candidate_ids(&second, &candidates)?;
        let chosen_session_id = chosen.session_id.clone();
        let chosen_process_id = chosen.process_id.clone();

        let new_row_version = persist::persist_launch_intent(
            &second,
            &loaded,
            &after_snapshot,
            input,
            &chosen,
            &execution_handle,
            self.core.service_generation,
        )?;

        second.commit().map_err(|_| {
            self.core.durability_uncertain = true;
            self.core.latch_profile_cleanup(profile_uid.clone());
            StoreError::DatabaseUnavailable
        })?;

        let prepared = super::process_journal_types::PreparedExecution::new(
            lease_id.as_str().to_string(),
            chosen_session_id,
            chosen_process_id,
            execution_request_id.to_string(),
            new_row_version,
        );

        let response = identity_response_from_loaded(&loaded)?;
        Ok(CommittedMutation::new(
            AutomationOperation::ExecutionStart,
            response,
            new_row_version,
            Ok(super::process_journal_types::ExecutionPreparationOutcome::Prepared(prepared)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_candidate_ids_produces_exact_batch() {
        let batch =
            generate_candidate_ids().unwrap_or_else(|_| panic!("should generate candidates"));
        assert_eq!(batch.len(), COLLISION_RETRIES);
        for triplet in &batch {
            assert_eq!(triplet.audit_id.len(), AUDIT_PREFIX.len() + 26);
            assert!(triplet.audit_id.starts_with(AUDIT_PREFIX));
            assert_eq!(triplet.session_id.len(), SESSION_PREFIX.len() + 26);
            assert!(triplet.session_id.starts_with(SESSION_PREFIX));
            assert_eq!(triplet.process_id.len(), PROCESS_PREFIX.len() + 26);
            assert!(triplet.process_id.starts_with(PROCESS_PREFIX));
        }
        let mut full_ids = std::collections::HashSet::new();
        for triplet in &batch {
            let full_triplet = (
                triplet.audit_id.clone(),
                triplet.session_id.clone(),
                triplet.process_id.clone(),
            );
            assert!(full_ids.insert(full_triplet), "no duplicate triplets");
        }
    }
}
