use rusqlite::{Transaction, named_params};

use crate::automation::lease::ServiceClockGeneration;

use super::super::super::super::{
    StoreError, process_journal_types::exit::VerifiedProcessExit, records,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn check_exact_revisions(
    transaction: &Transaction<'_>,
    lease_id: &str,
    session_id: &str,
    process_id: &str,
    service_generation: ServiceClockGeneration,
    expected_successor_session_row: u64,
    expected_successor_process_row: u64,
    proof: &VerifiedProcessExit,
    expected_proof_timestamp: &records::StoredTimestamp,
) -> Result<bool, StoreError> {
    let lease_gen =
        i64::try_from(service_generation.get()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let session_row_i64 = i64::try_from(expected_successor_session_row)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let process_row_i64 = i64::try_from(expected_successor_process_row)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let fence_i64 = i64::try_from(proof.observed_fencing_generation().get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let session_binding_str = proof.session_binding_digest().map(|d| d.to_string());

    let session_parity_count: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM lease_sessions ls
             JOIN lease_session_revisions lsr ON lsr.session_id = ls.session_id
                AND lsr.lease_id = ls.lease_id
                AND lsr.service_generation = ls.service_generation
                AND lsr.row_version = ls.row_version
             WHERE ls.session_id = :session_id
               AND ls.lease_id = :lease_id
               AND ls.service_generation = :service_generation
               AND ls.state = 'CLOSED'
               AND ls.row_version = :expected_row
               AND ls.session_binding_digest IS lsr.session_binding_digest
               AND ls.observed_fencing_generation = lsr.observed_fencing_generation
               AND ls.reconnect_permitted = lsr.reconnect_permitted
               AND ls.created_at_utc IS lsr.created_at_utc
               AND ls.created_at_seconds IS lsr.created_at_seconds
               AND ls.created_at_nanos IS lsr.created_at_nanos
               AND ls.closed_at_utc IS lsr.closed_at_utc
               AND ls.closed_at_seconds IS lsr.closed_at_seconds
               AND ls.closed_at_nanos IS lsr.closed_at_nanos
               AND ls.closed_disposition IS lsr.closed_disposition
               AND ls.state = lsr.state",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
                ":expected_row": session_row_i64,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if session_parity_count != 1 {
        return Ok(false);
    }

    let process_parity_count: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM lease_processes lp
             JOIN lease_process_revisions lpr ON lpr.process_id = lp.process_id
                AND lpr.lease_id = lp.lease_id
                AND lpr.service_generation = lp.service_generation
                AND lpr.row_version = lp.row_version
             WHERE lp.process_id = :process_id
               AND lp.lease_id = :lease_id
               AND lp.session_id = :session_id
               AND lp.service_generation = :service_generation
               AND lp.state = 'EXITED'
               AND lp.row_version = :expected_row
               AND lpr.session_row_version = :expected_session_row
               AND lp.process_id_number = lpr.process_id_number
               AND lp.execution_handle IS lpr.execution_handle
               AND lp.worker_identity IS lpr.worker_identity
               AND lp.observed_fencing_generation = lpr.observed_fencing_generation
               AND lp.launch_intent_at_utc IS lpr.launch_intent_at_utc
               AND lp.launch_intent_at_seconds IS lpr.launch_intent_at_seconds
               AND lp.launch_intent_at_nanos IS lpr.launch_intent_at_nanos
               AND lp.started_at_utc IS lpr.started_at_utc
               AND lp.started_at_seconds IS lpr.started_at_seconds
               AND lp.started_at_nanos IS lpr.started_at_nanos
               AND lp.stop_requested_at_utc IS lpr.stop_requested_at_utc
               AND lp.stop_requested_at_seconds IS lpr.stop_requested_at_seconds
               AND lp.stop_requested_at_nanos IS lpr.stop_requested_at_nanos
               AND lp.ended_at_utc IS lpr.ended_at_utc
               AND lp.ended_at_seconds IS lpr.ended_at_seconds
               AND lp.ended_at_nanos IS lpr.ended_at_nanos
               AND lp.exit_code IS lpr.exit_code
               AND lp.record_format_version = lpr.record_format_version
               AND lp.execution_request_id = lpr.execution_request_id
               AND lp.execution_request_digest IS lpr.execution_request_digest
               AND lp.session_id = lpr.session_id
               AND lp.session_action IS lpr.session_action
               AND lp.harness_digest IS lpr.harness_digest
               AND lp.config_digest IS lpr.config_digest
               AND lp.protocol_digest IS lpr.protocol_digest
               AND lp.protocol_version IS lpr.protocol_version
               AND lp.process_boot_identity IS lpr.process_boot_identity
               AND lp.process_start_ticks IS lpr.process_start_ticks
               AND lp.executable_digest IS lpr.executable_digest
               AND lp.executable_device IS lpr.executable_device
               AND lp.executable_inode IS lpr.executable_inode
               AND lp.cgroup_digest IS lpr.cgroup_digest
               AND lp.heartbeat_at_utc IS lpr.heartbeat_at_utc
               AND lp.heartbeat_at_seconds IS lpr.heartbeat_at_seconds
               AND lp.heartbeat_at_nanos IS lpr.heartbeat_at_nanos
               AND lp.heartbeat_monotonic_nanos IS lpr.heartbeat_monotonic_nanos
               AND lp.heartbeat_service_generation IS lpr.heartbeat_service_generation
               AND lp.exit_class IS lpr.exit_class
               AND lp.recovery_disposition = lpr.recovery_disposition
               AND lp.state = lpr.state",
            named_params! {
                ":process_id": process_id,
                ":lease_id": lease_id,
                ":session_id": session_id,
                ":service_generation": lease_gen,
                ":expected_row": process_row_i64,
                ":expected_session_row": session_row_i64,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if process_parity_count != 1 {
        return Ok(false);
    }

    let session_revisions_next: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM lease_session_revisions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND row_version > :row",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
                ":row": session_row_i64,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if session_revisions_next != 0 {
        return Ok(false);
    }

    let process_revisions_next: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM lease_process_revisions
             WHERE process_id = :process_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND row_version > :row",
            named_params! {
                ":process_id": process_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
                ":row": process_row_i64,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if process_revisions_next != 0 {
        return Ok(false);
    }

    let _ = session_binding_str;
    let _ = expected_proof_timestamp;
    let _ = fence_i64;
    let _ = proof;

    Ok(true)
}
