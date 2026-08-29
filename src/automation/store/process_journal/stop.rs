use rusqlite::{OptionalExtension, TransactionBehavior, named_params};

use crate::automation::{
    contracts::{FencingGeneration, LeaseId, LeaseStatus},
    lease::ClockSample,
};

use super::super::{
    StoreError, lifecycle, load, load_parse,
    process_journal_types::{
        CommittedStop, ProcessStopDisposition, RunningExecution, StartingExecution,
    },
};

#[path = "stop/validate.rs"]
mod validate;

#[path = "stop/persist.rs"]
mod persist;

impl super::super::ReadyStore {
    pub(in crate::automation::store) fn request_stop_starting(
        &mut self,
        token: &mut StartingExecution,
        disposition: &ProcessStopDisposition,
        now: &ClockSample,
    ) -> Result<CommittedStop, StoreError> {
        if !token.is_available() {
            return Err(StoreError::InvalidTransition);
        }

        if token.service_generation() != self.core.service_generation {
            return Err(StoreError::ConcurrentMutation);
        }

        let audit_candidates = lifecycle::persist::AuditCandidates::new()?;

        let lease_id_str = token.lease().to_string();
        let session_id = token.session().to_string();
        let process_id = token.process().to_string();
        let execution_request_id = token.execution_request().to_string();
        let committed_lease_row_version = token.committed_lease_row_version();
        let process_row_version = token.process_row_version();

        request_stop_inner(
            self,
            &lease_id_str,
            &session_id,
            &process_id,
            &execution_request_id,
            committed_lease_row_version,
            process_row_version,
            true,
            disposition,
            now,
            token,
            &audit_candidates,
            None,
        )
    }

    pub(in crate::automation::store) fn request_stop_running(
        &mut self,
        token: &mut RunningExecution,
        disposition: &ProcessStopDisposition,
        now: &ClockSample,
    ) -> Result<CommittedStop, StoreError> {
        if !token.is_available() {
            return Err(StoreError::InvalidTransition);
        }

        if token.service_generation() != self.core.service_generation {
            return Err(StoreError::ConcurrentMutation);
        }

        let audit_candidates = lifecycle::persist::AuditCandidates::new()?;

        let lease_id_str = token.lease().to_string();
        let session_id = token.session().to_string();
        let process_id = token.process().to_string();
        let execution_request_id = token.execution_request().to_string();
        let committed_lease_row_version = token.committed_lease_row_version();
        let token_session_row_version = token.session_row_version();
        let process_row_version = token.process_row_version();
        let token_fencing_gen_i64 = i64::try_from(token.observed_fencing_generation().get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        request_stop_inner(
            self,
            &lease_id_str,
            &session_id,
            &process_id,
            &execution_request_id,
            committed_lease_row_version,
            process_row_version,
            false,
            disposition,
            now,
            token,
            &audit_candidates,
            Some((token_session_row_version, token_fencing_gen_i64)),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn request_stop_inner<T: TokenLike>(
    store: &mut super::super::ReadyStore,
    lease_id_str: &str,
    session_id: &str,
    process_id: &str,
    execution_request_id: &str,
    committed_lease_row_version: u64,
    process_row_version: u64,
    is_starting: bool,
    disposition: &ProcessStopDisposition,
    now: &ClockSample,
    token: &mut T,
    audit_candidates: &lifecycle::persist::AuditCandidates,
    running_token_values: Option<(u64, i64)>,
) -> Result<CommittedStop, StoreError> {
    let first = store
        .core
        .connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    let Some(loaded) = load::lease_by_id(&first, lease_id_str)? else {
        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::ConcurrentMutation);
    };

    if loaded.origin_generation != store.core.service_generation {
        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::ConcurrentMutation);
    }

    let lease_gen = i64::try_from(loaded.origin_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let boot_identity_deferred: Option<String> = first
        .query_row(
            "SELECT boot_identity FROM service_generations
             WHERE service_generation = :service_generation AND start_outcome = 'READY'",
            named_params! {
                ":service_generation": lease_gen,
            },
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if boot_identity_deferred.as_deref() != Some(store.core.boot_identity.canonical()) {
        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::InvalidBootIdentity);
    }

    let terminal_lease = matches!(
        loaded.lease.status(),
        LeaseStatus::Closed | LeaseStatus::Revoked | LeaseStatus::Expired
    );
    if !terminal_lease
        && !matches!(
            loaded.lease.status(),
            LeaseStatus::Active | LeaseStatus::Renewing | LeaseStatus::Error
        )
    {
        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::InvalidTransition);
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

    let expected_lease_row_version = if terminal_lease {
        committed_lease_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?
    } else {
        committed_lease_row_version
    };
    if loaded.row_version != expected_lease_row_version {
        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::ConcurrentMutation);
    }

    let boot_identity_canonical = store.core.boot_identity.canonical().to_owned();

    let (session_row_version, fencing_gen_i64) = if is_starting {
        validate::validate_deferred_starting(
            &first,
            session_id,
            process_id,
            lease_id_str,
            execution_request_id,
            lease_gen,
            process_row_version,
            &boot_identity_canonical,
        )?
    } else {
        let (token_session_ver, token_fence_gen) =
            running_token_values.ok_or(StoreError::IntegrityCheckFailed)?;
        validate::validate_deferred_running(
            &first,
            session_id,
            process_id,
            lease_id_str,
            execution_request_id,
            lease_gen,
            process_row_version,
            token_session_ver,
            token_fence_gen,
            &boot_identity_canonical,
        )?
    };

    first
        .commit()
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if store.core.has_cleanup_deferred() {
        return Err(StoreError::RecoveryRequired);
    }

    let lease_id_parsed: LeaseId = lease_id_str
        .parse()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    store
        .core
        .validate_lease_authority_guards(&lease_id_parsed, &loaded.snapshot)?;

    if store.core.has_cleanup_deferred() {
        return Err(StoreError::RecoveryRequired);
    }

    let second = store
        .core
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    let Some(loaded_gen_check) = load::lease_by_id(&second, lease_id_str)? else {
        second
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::ConcurrentMutation);
    };

    if loaded_gen_check.origin_generation != store.core.service_generation {
        second
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::ConcurrentMutation);
    }

    let boot_identity_check: Option<String> = second
        .query_row(
            "SELECT boot_identity FROM service_generations
             WHERE service_generation = :service_generation AND start_outcome = 'READY'",
            named_params! {
                ":service_generation": lease_gen,
            },
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if boot_identity_check.as_deref() != Some(boot_identity_canonical.as_str()) {
        second
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::InvalidBootIdentity);
    }

    let Some(mut loaded) = load::lease_by_id(&second, lease_id_str)? else {
        second
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::ConcurrentMutation);
    };

    let terminal_lease = matches!(
        loaded.lease.status(),
        LeaseStatus::Closed | LeaseStatus::Revoked | LeaseStatus::Expired
    );
    if !terminal_lease
        && !matches!(
            loaded.lease.status(),
            LeaseStatus::Active | LeaseStatus::Renewing | LeaseStatus::Error
        )
    {
        second
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::InvalidTransition);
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

    let expected_lease_row_version = if terminal_lease {
        committed_lease_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?
    } else {
        committed_lease_row_version
    };
    if loaded.row_version != expected_lease_row_version {
        second
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        return Err(StoreError::ConcurrentMutation);
    }

    if is_starting {
        validate::validate_immediate_starting(
            &second,
            session_id,
            process_id,
            lease_id_str,
            execution_request_id,
            lease_gen,
            process_row_version,
            session_row_version,
            fencing_gen_i64,
            &boot_identity_canonical,
        )?;
    } else {
        validate::validate_immediate_running(
            &second,
            session_id,
            process_id,
            lease_id_str,
            execution_request_id,
            lease_gen,
            process_row_version,
            session_row_version,
            fencing_gen_i64,
            &boot_identity_canonical,
        )?;
    }

    if !terminal_lease {
        persist::apply_stop_termination(&mut loaded.lease, disposition, now)?;
    }

    let profile_uid = loaded.snapshot.profile_uid().clone();

    let new_session_row_version = session_row_version
        .checked_add(1)
        .ok_or(StoreError::IntegrityCheckFailed)?;

    let new_process_row_version = process_row_version
        .checked_add(1)
        .ok_or(StoreError::IntegrityCheckFailed)?;

    persist::update_session(
        &second,
        session_id,
        lease_id_str,
        lease_gen,
        session_row_version,
        new_session_row_version,
    )?;
    let source_state = if is_starting { "STARTING" } else { "RUNNING" };
    persist::update_process(
        &second,
        process_id,
        session_id,
        lease_id_str,
        execution_request_id,
        lease_gen,
        process_row_version,
        new_process_row_version,
        source_state,
        now,
    )?;
    persist::update_session_revisions(
        &second,
        session_id,
        lease_id_str,
        lease_gen,
        new_session_row_version,
    )?;
    persist::update_process_revisions(
        &second,
        process_id,
        session_id,
        lease_id_str,
        execution_request_id,
        lease_gen,
        new_process_row_version,
        new_session_row_version,
    )?;

    let after_snapshot = loaded.lease.snapshot();
    let new_lease_cas_version = lifecycle::persist::persist_with_audit_candidates(
        &second,
        &loaded,
        &after_snapshot,
        now.wall(),
        lifecycle::persist::AuditActor::Service,
        store.core.service_generation,
        audit_candidates,
    )?;

    load::validate_all_leases(&second)?;

    let observed_fencing_gen_u64 =
        u64::try_from(fencing_gen_i64).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let observed_fencing = FencingGeneration::from_value(observed_fencing_gen_u64)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let result_committed_stop = CommittedStop::new(
        lease_id_str.to_string(),
        session_id.to_string(),
        process_id.to_string(),
        execution_request_id.to_string(),
        new_lease_cas_version,
        new_session_row_version,
        new_process_row_version,
        observed_fencing,
        store.core.service_generation,
    )?;

    token.mark_consumed();

    second.commit().map_err(|_| {
        store.core.durability_uncertain = true;
        store.core.latch_profile_cleanup(profile_uid);
        StoreError::DatabaseUnavailable
    })?;

    Ok(result_committed_stop)
}

trait TokenLike {
    fn mark_consumed(&mut self);
}

impl TokenLike for StartingExecution {
    fn mark_consumed(&mut self) {
        self.mark_commit_attempted();
    }
}

impl TokenLike for RunningExecution {
    fn mark_consumed(&mut self) {
        self.mark_commit_uncertain();
    }
}
