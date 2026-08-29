use rusqlite::{Transaction, named_params};

use crate::automation::{
    contracts::ExecutionHandle,
    lease::{LeaseSnapshot, PersistedLeaseState, ServiceClockGeneration},
};

use super::super::{
    StoreError, lifecycle,
    load::{self, LoadedLease},
    process_journal_types::ExecutionPreparationInput,
    records::StoredTimestamp,
};

pub(in crate::automation::store) fn choose_candidate_ids(
    transaction: &Transaction<'_>,
    candidates: &[super::CandidateIds],
) -> Result<super::CandidateIds, StoreError> {
    for candidate in candidates {
        let audit_exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_events WHERE audit_event_id = ?1)",
                [&candidate.audit_id],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if audit_exists {
            continue;
        }

        let session_exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM lease_sessions WHERE session_id = ?1)",
                [&candidate.session_id],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if session_exists {
            continue;
        }

        let process_exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM lease_processes WHERE process_id = ?1)",
                [&candidate.process_id],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if !process_exists {
            return Ok(super::CandidateIds {
                audit_id: candidate.audit_id.clone(),
                session_id: candidate.session_id.clone(),
                process_id: candidate.process_id.clone(),
            });
        }
    }

    Err(StoreError::IdentifierCollision)
}

pub(in crate::automation::store) fn persist_launch_intent(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    after: &LeaseSnapshot,
    input: &ExecutionPreparationInput<'_>,
    candidate_ids: &super::CandidateIds,
    execution_handle: &ExecutionHandle,
    current_generation: ServiceClockGeneration,
) -> Result<u64, StoreError> {
    if !matches!(after.persisted_state(), PersistedLeaseState::Active(_)) {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if !matches!(
        loaded.process_audit,
        load::audit::ProcessAuditProjection::None
    ) {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let event_at = input.clock_sample().wall();
    let now = StoredTimestamp::from_utc(event_at)?;

    let audit_sequence = loaded.next_audit_sequence;

    let next_sequence = loaded
        .next_audit_sequence
        .checked_add(1)
        .ok_or(StoreError::IntegrityCheckFailed)?;

    let base_row_version = lifecycle::persist::persist(
        transaction,
        loaded,
        after,
        event_at,
        lifecycle::persist::AuditActor::Service,
        current_generation,
    )?;

    let new_row_version = base_row_version
        .checked_add(1)
        .ok_or(StoreError::ConcurrentMutation)?;

    let fencing_gen = input.lease_control().fencing_generation.get();

    insert_lease_session(transaction, loaded, candidate_ids, &now, fencing_gen)?;

    insert_lease_session_revision(transaction, loaded, candidate_ids, &now, fencing_gen)?;

    insert_lease_process(
        transaction,
        loaded,
        candidate_ids,
        execution_handle,
        input,
        fencing_gen,
        &now,
    )?;

    insert_lease_process_revision(
        transaction,
        loaded,
        candidate_ids,
        execution_handle,
        input,
        fencing_gen,
        &now,
    )?;

    insert_process_event_details(transaction, loaded, candidate_ids, input)?;

    update_lease_for_audit(
        transaction,
        loaded,
        base_row_version,
        new_row_version,
        next_sequence,
    )?;

    insert_audit_event(
        transaction,
        loaded,
        candidate_ids,
        input,
        &now,
        current_generation,
        audit_sequence,
        fencing_gen,
    )?;

    load::validate_all_leases(transaction)?;

    Ok(new_row_version)
}

fn insert_lease_session(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    candidate_ids: &super::CandidateIds,
    now: &StoredTimestamp<'_>,
    fencing_generation: u64,
) -> Result<(), StoreError> {
    let origin_generation = i64::try_from(loaded.origin_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let fencing_gen =
        i64::try_from(fencing_generation).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let inserted = transaction
        .execute(
            "INSERT INTO lease_sessions (
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             ) VALUES (
                :session_id, :lease_id, :service_generation, 'OPEN', 0, NULL,
                :fencing_generation, 1,
                :now_utc, :now_seconds, :now_nanos,
                NULL, NULL, NULL, NULL)",
            named_params! {
                ":session_id": &candidate_ids.session_id,
                ":lease_id": loaded.snapshot.lease_id().as_str(),
                ":service_generation": origin_generation,
                ":fencing_generation": fencing_gen,
                ":now_utc": now.wire,
                ":now_seconds": now.seconds,
                ":now_nanos": now.nanos,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

fn insert_lease_session_revision(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    candidate_ids: &super::CandidateIds,
    now: &StoredTimestamp<'_>,
    fencing_generation: u64,
) -> Result<(), StoreError> {
    let fencing_gen =
        i64::try_from(fencing_generation).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let inserted = transaction
        .execute(
            "INSERT INTO lease_session_revisions (
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             ) VALUES (
                :session_id, :lease_id, :service_generation, 'OPEN', 0, NULL,
                :fencing_generation, 1,
                :now_utc, :now_seconds, :now_nanos,
                NULL, NULL, NULL, NULL)",
            named_params! {
                ":session_id": &candidate_ids.session_id,
                ":lease_id": loaded.snapshot.lease_id().as_str(),
                ":service_generation": i64::try_from(loaded.origin_generation.get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":fencing_generation": fencing_gen,
                ":now_utc": now.wire,
                ":now_seconds": now.seconds,
                ":now_nanos": now.nanos,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

fn insert_lease_process(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    candidate_ids: &super::CandidateIds,
    execution_handle: &ExecutionHandle,
    input: &ExecutionPreparationInput<'_>,
    fencing_generation: u64,
    now: &StoredTimestamp<'_>,
) -> Result<(), StoreError> {
    let origin_generation = i64::try_from(loaded.origin_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let fencing_gen =
        i64::try_from(fencing_generation).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let inserted = transaction
        .execute(
            "INSERT INTO lease_processes (
                process_id, lease_id, service_generation, state, execution_handle,
                worker_identity, observed_fencing_generation,
                launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
                record_format_version, execution_request_id, execution_request_digest,
                session_id, session_action, row_version,
                harness_digest, config_digest, protocol_digest, protocol_version,
                recovery_disposition
             ) SELECT
                ?1, ?2, ?3, 'LAUNCH_INTENT',
                ?4, l.worker_identity, ?5,
                ?6, ?7, ?8,
                2, ?9, ?10,
                ?11, 'CREATE', 1,
                ?12, ?13, ?14, ?15,
                'NONE'
             FROM leases l WHERE l.lease_id = ?2",
            rusqlite::params![
                &candidate_ids.process_id,
                loaded.snapshot.lease_id().as_str(),
                origin_generation,
                execution_handle.as_str(),
                fencing_gen,
                now.wire,
                now.seconds,
                now.nanos,
                input.execution_request_id().as_str(),
                input
                    .execution_config_binding()
                    .execution_request_digest()
                    .to_string(),
                &candidate_ids.session_id,
                input
                    .execution_config_binding()
                    .harness_digest()
                    .to_string(),
                input.execution_config_binding().config_digest().to_string(),
                input
                    .execution_config_binding()
                    .protocol_digest()
                    .to_string(),
                input.execution_config_binding().protocol_version().as_str(),
            ],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

fn insert_lease_process_revision(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    candidate_ids: &super::CandidateIds,
    execution_handle: &ExecutionHandle,
    input: &ExecutionPreparationInput<'_>,
    fencing_generation: u64,
    now: &StoredTimestamp<'_>,
) -> Result<(), StoreError> {
    let origin_generation = i64::try_from(loaded.origin_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let fencing_gen =
        i64::try_from(fencing_generation).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let inserted = transaction
        .execute(
            "INSERT INTO lease_process_revisions (
                process_id, lease_id, service_generation, state, execution_handle,
                worker_identity, observed_fencing_generation,
                launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
                record_format_version, execution_request_id, execution_request_digest,
                session_id, session_row_version, session_action, row_version,
                harness_digest, config_digest, protocol_digest, protocol_version,
                recovery_disposition
             ) SELECT
                ?1, ?2, ?3, 'LAUNCH_INTENT',
                ?4, l.worker_identity, ?5,
                ?6, ?7, ?8,
                2, ?9, ?10,
                ?11, 1, 'CREATE', 1,
                ?12, ?13, ?14, ?15,
                'NONE'
             FROM leases l WHERE l.lease_id = ?2",
            rusqlite::params![
                &candidate_ids.process_id,
                loaded.snapshot.lease_id().as_str(),
                origin_generation,
                execution_handle.as_str(),
                fencing_gen,
                now.wire,
                now.seconds,
                now.nanos,
                input.execution_request_id().as_str(),
                input
                    .execution_config_binding()
                    .execution_request_digest()
                    .to_string(),
                &candidate_ids.session_id,
                input
                    .execution_config_binding()
                    .harness_digest()
                    .to_string(),
                input.execution_config_binding().config_digest().to_string(),
                input
                    .execution_config_binding()
                    .protocol_digest()
                    .to_string(),
                input.execution_config_binding().protocol_version().as_str(),
            ],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

fn insert_process_event_details(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    candidate_ids: &super::CandidateIds,
    input: &ExecutionPreparationInput<'_>,
) -> Result<(), StoreError> {
    let inserted = transaction
        .execute(
            "INSERT INTO process_event_details (
                audit_event_id, lease_id, process_id, record_format_version,
                session_id, execution_request_id, process_row_version,
                session_row_version, exit_class
             ) VALUES (
                :audit_event_id, :lease_id, :process_id, 2,
                :session_id, :execution_request_id, 1, 1, NULL)",
            named_params! {
                ":audit_event_id": &candidate_ids.audit_id,
                ":lease_id": loaded.snapshot.lease_id().as_str(),
                ":process_id": &candidate_ids.process_id,
                ":session_id": &candidate_ids.session_id,
                ":execution_request_id": input.execution_request_id().as_str(),
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

fn update_lease_for_audit(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    expected_row_version: u64,
    new_row_version: u64,
    next_sequence: u64,
) -> Result<(), StoreError> {
    let changed = transaction
        .execute(
            "UPDATE leases SET
                row_version = :new_row_version,
                next_audit_sequence = :next_sequence
             WHERE lease_id = :lease_id
               AND row_version = :expected_row_version
               AND next_audit_sequence = :expected_sequence",
            named_params! {
                ":new_row_version": i64::try_from(new_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":next_sequence": i64::try_from(next_sequence)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":lease_id": loaded.snapshot.lease_id().as_str(),
                ":expected_row_version": i64::try_from(expected_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":expected_sequence": i64::try_from(loaded.next_audit_sequence)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

#[allow(clippy::too_many_arguments)]
// Transaction, loaded lease, candidate IDs, input, timestamp, generation, sequence, fencing are
// closed transaction/evidence inputs; regrouping is outside scope of lint-only patch
fn insert_audit_event(
    transaction: &Transaction<'_>,
    loaded: &LoadedLease,
    candidate_ids: &super::CandidateIds,
    input: &ExecutionPreparationInput<'_>,
    now: &StoredTimestamp<'_>,
    current_generation: ServiceClockGeneration,
    sequence: u64,
    fencing_generation: u64,
) -> Result<(), StoreError> {
    let fencing_gen =
        i64::try_from(fencing_generation).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let inserted = transaction
        .execute(
            "INSERT INTO audit_events (
                audit_event_id, lease_id, sequence, service_generation, event_type,
                outcome, lease_status, recovery_state, quarantined,
                event_at_utc, event_at_seconds, event_at_nanos, actor,
                client_request_id, tenant_id, work_order_id, work_order_digest,
                run_id, attempt_id, role, provider, profile_uid, profile_ref,
                repository_id, workspace_id, environment, authenticated_caller,
                host_identity, fencing_generation, effective_policy_digest,
                refusal_code, reason_code
             ) SELECT
                ?1, l.lease_id, ?2, ?3,
                'process.launch-intent', 'recorded', 'ACTIVE', l.recovery_state, l.quarantined,
                ?4, ?5, ?6, 'service',
                r.client_request_id, l.tenant_id, l.work_order_id,
                l.work_order_digest, l.run_id, l.attempt_id, l.role, l.provider,
                l.profile_uid, l.profile_ref, l.repository_id, l.workspace_id,
                l.environment, l.authenticated_caller, l.host_identity,
                ?7, ?8, NULL, NULL
             FROM leases l JOIN lease_requests r ON r.request_record_id = l.request_record_id
             WHERE l.lease_id = ?9",
            rusqlite::params![
                &candidate_ids.audit_id,
                i64::try_from(sequence).map_err(|_| StoreError::IntegrityCheckFailed)?,
                i64::try_from(current_generation.get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                now.wire,
                now.seconds,
                now.nanos,
                fencing_gen,
                input.effective_policy().digest().to_string(),
                loaded.snapshot.lease_id().as_str(),
            ],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}
