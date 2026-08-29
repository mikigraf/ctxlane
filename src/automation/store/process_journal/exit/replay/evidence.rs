use rusqlite::{Transaction, named_params};

use crate::automation::lease::ServiceClockGeneration;

use super::super::super::super::{StoreError, load, process_journal_types, records};
use process_journal_types::exit::VerifiedProcessExit;

#[allow(clippy::too_many_arguments)]
pub(super) fn check_exact_exit_evidence(
    transaction: &Transaction<'_>,
    lease_id_str: &str,
    session_id: &str,
    process_id: &str,
    execution_request_id: &str,
    service_generation: ServiceClockGeneration,
    proof: &VerifiedProcessExit,
    loaded: &load::LoadedLease,
    expected_proof_timestamp: &records::StoredTimestamp<'_>,
    expected_session_row: u64,
    expected_process_row: u64,
) -> Result<bool, StoreError> {
    let lease_gen =
        i64::try_from(service_generation.get()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let session_row_i64 =
        i64::try_from(expected_session_row).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let process_row_i64 =
        i64::try_from(expected_process_row).map_err(|_| StoreError::IntegrityCheckFailed)?;

    if !check_exact_detail_audit(
        transaction,
        lease_id_str,
        session_id,
        process_id,
        execution_request_id,
        lease_gen,
        proof,
        loaded,
        expected_proof_timestamp,
        session_row_i64,
        process_row_i64,
    )? {
        return Ok(false);
    }

    if !check_exact_capacity(transaction, lease_id_str, expected_proof_timestamp)? {
        return Ok(false);
    }

    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn check_exact_detail_audit(
    transaction: &Transaction<'_>,
    lease_id_str: &str,
    session_id: &str,
    process_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    proof: &VerifiedProcessExit,
    loaded: &load::LoadedLease,
    expected_proof_timestamp: &records::StoredTimestamp<'_>,
    session_row_i64: i64,
    process_row_i64: i64,
) -> Result<bool, StoreError> {
    let expected_audit_sequence = loaded
        .next_audit_sequence
        .checked_sub(1)
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let expected_audit_sequence_i64 =
        i64::try_from(expected_audit_sequence).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let l_row_version =
        i64::try_from(loaded.row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let l_next_audit_sequence =
        i64::try_from(loaded.next_audit_sequence).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let proof_fence = i64::try_from(proof.observed_fencing_generation().get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let expected_outcome = proof.exit_class().outcome();
    let exit_class_str = proof.exit_class().as_str();

    let count: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM process_event_details ped
             JOIN audit_events ae ON ped.audit_event_id = ae.audit_event_id
             JOIN leases l ON ae.lease_id = l.lease_id
             JOIN lease_requests r ON r.request_record_id = l.request_record_id
             WHERE ped.lease_id = :lease_id
             AND ped.session_id = :session_id
             AND ped.process_id = :process_id
             AND ped.execution_request_id = :execution_request_id
             AND ped.record_format_version = 2
             AND ped.process_row_version = :process_row
             AND ped.session_row_version = :session_row
             AND ped.exit_class = :exit_class
             AND ae.lease_id = :lease_id
             AND ae.sequence = :expected_seq
             AND ae.service_generation = :lease_gen
             AND ae.event_type = 'process.exited'
             AND ae.actor = 'service'
             AND ae.outcome = :outcome
             AND ae.event_at_utc = :event_utc
             AND ae.event_at_seconds = :event_sec
             AND ae.event_at_nanos = :event_nano
             AND l.lease_id = :lease_id
             AND l.row_version = :l_row_version
             AND l.next_audit_sequence = :l_next_seq
             AND l.status IN ('CLOSED', 'REVOKED', 'EXPIRED')
             AND l.recovery_state = 'NONE'
             AND l.quarantined = 0
             AND ae.lease_status = l.status
             AND ae.recovery_state = l.recovery_state
             AND ae.quarantined = l.quarantined
             AND ae.fencing_generation = l.fencing_generation
             AND ae.fencing_generation = :proof_fence
             AND ae.effective_policy_digest IS l.effective_policy_digest
             AND ae.refusal_code IS l.refusal_code
             AND ae.reason_code IS l.reason_code
             AND ae.client_request_id = r.client_request_id
             AND ae.tenant_id = l.tenant_id
             AND ae.work_order_id = l.work_order_id
             AND ae.work_order_digest = l.work_order_digest
             AND ae.run_id = l.run_id
             AND ae.attempt_id = l.attempt_id
             AND ae.role = l.role
             AND ae.provider = l.provider
             AND ae.profile_uid = l.profile_uid
             AND ae.profile_ref = l.profile_ref
             AND ae.repository_id = l.repository_id
             AND ae.workspace_id = l.workspace_id
             AND ae.environment = l.environment
             AND ae.authenticated_caller = l.authenticated_caller
             AND ae.host_identity = l.host_identity",
            named_params! {
                ":lease_id": lease_id_str,
                ":session_id": session_id,
                ":process_id": process_id,
                ":execution_request_id": execution_request_id,
                ":process_row": process_row_i64,
                ":session_row": session_row_i64,
                ":exit_class": exit_class_str,
                ":lease_gen": lease_gen,
                ":expected_seq": expected_audit_sequence_i64,
                ":outcome": expected_outcome,
                ":event_utc": expected_proof_timestamp.wire,
                ":event_sec": expected_proof_timestamp.seconds,
                ":event_nano": expected_proof_timestamp.nanos,
                ":l_row_version": l_row_version,
                ":l_next_seq": l_next_audit_sequence,
                ":proof_fence": proof_fence,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if count != 1 {
        return Ok(false);
    }

    let extra_exited_count: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM process_event_details ped
             JOIN audit_events ae ON ped.audit_event_id = ae.audit_event_id
             WHERE ped.lease_id = :lease_id AND ped.process_id = :process_id
             AND ae.event_type = 'process.exited'",
            named_params! {
                ":lease_id": lease_id_str,
                ":process_id": process_id,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if extra_exited_count != 1 {
        return Ok(false);
    }

    Ok(true)
}

fn check_exact_capacity(
    transaction: &Transaction<'_>,
    lease_id_str: &str,
    expected_proof_timestamp: &records::StoredTimestamp<'_>,
) -> Result<bool, StoreError> {
    let (total_count, distinct_dims, all_released, all_matched_timestamp): (
        i64,
        i64,
        Option<i64>,
        Option<i64>,
    ) = transaction
        .query_row(
            "SELECT
                COUNT(*),
                COUNT(DISTINCT capacity_dimension),
                SUM(CASE WHEN state = 'RELEASED' THEN 1 ELSE 0 END),
                SUM(CASE
                    WHEN released_at_utc = :expected_utc
                    AND released_at_seconds = :expected_sec
                    AND released_at_nanos = :expected_nano
                    THEN 1 ELSE 0 END)
             FROM capacity_reservations
             WHERE lease_id = :lease_id",
            named_params! {
                ":lease_id": lease_id_str,
                ":expected_utc": expected_proof_timestamp.wire,
                ":expected_sec": expected_proof_timestamp.seconds,
                ":expected_nano": expected_proof_timestamp.nanos,
            },
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if total_count != 4 || distinct_dims != 4 {
        return Ok(false);
    }

    if all_released != Some(4) || all_matched_timestamp != Some(4) {
        return Ok(false);
    }

    let dims_correct: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations
             WHERE lease_id = :lease_id
             AND capacity_dimension IN ('profile', 'provider', 'caller', 'host')",
            named_params! {
                ":lease_id": lease_id_str,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if dims_correct != 4 {
        return Ok(false);
    }

    Ok(true)
}
