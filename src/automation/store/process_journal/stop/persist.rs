use rusqlite::{Transaction, named_params};

use crate::automation::lease::{ClockSample, Lease, LeaseDomainError};

use crate::automation::store::{
    StoreError, process_journal_types::ProcessStopDisposition, records::StoredTimestamp,
};

pub(super) fn apply_stop_termination(
    lease: &mut Lease,
    disposition: &ProcessStopDisposition,
    now: &ClockSample,
) -> Result<(), StoreError> {
    let reason = disposition.reason_code();
    let is_close = disposition.is_close();

    lease
        .apply_process_stop(reason, is_close, now)
        .map_err(|error| map_lease_domain_error(&error))
}

fn map_lease_domain_error(err: &LeaseDomainError) -> StoreError {
    use crate::automation::lease::LeaseDomainError as LDE;
    match err {
        LDE::InvalidReason { .. }
        | LDE::ClockGenerationMismatch
        | LDE::ClockBeforeIssuance
        | LDE::MonotonicRegression => StoreError::InvalidRequest,
        LDE::InvalidTransition { .. } | LDE::LeaseNotActive => StoreError::InvalidTransition,
        _ => StoreError::IntegrityCheckFailed,
    }
}

pub(super) fn update_session(
    transaction: &Transaction<'_>,
    session_id: &str,
    lease_id: &str,
    lease_gen: i64,
    old_row_version: u64,
    new_row_version: u64,
) -> Result<(), StoreError> {
    let old_row_i64 =
        i64::try_from(old_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_row_i64 =
        i64::try_from(new_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let rows = transaction
        .execute(
            "UPDATE lease_sessions SET
                state = 'CLOSING',
                reconnect_permitted = 0,
                row_version = :new_row_version
             WHERE session_id = :session_id
               AND lease_id = :lease_id
               AND service_generation = :service_generation
               AND state = 'OPEN'
               AND row_version = :old_row_version",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
                ":old_row_version": old_row_i64,
                ":new_row_version": new_row_i64,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if rows != 1 {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn update_process(
    transaction: &Transaction<'_>,
    process_id: &str,
    session_id: &str,
    lease_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    old_row_version: u64,
    new_row_version: u64,
    source_state: &str,
    now: &ClockSample,
) -> Result<(), StoreError> {
    let now_ts =
        StoredTimestamp::from_utc(now.wall()).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let old_row_i64 =
        i64::try_from(old_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_row_i64 =
        i64::try_from(new_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let rows = transaction
        .execute(
            "UPDATE lease_processes SET
                state = 'STOPPING',
                stop_requested_at_utc = :stop_requested_at_utc,
                stop_requested_at_seconds = :stop_requested_at_seconds,
                stop_requested_at_nanos = :stop_requested_at_nanos,
                row_version = :new_row_version
             WHERE process_id = :process_id
               AND lease_id = :lease_id
               AND session_id = :session_id
               AND execution_request_id = :execution_request_id
               AND record_format_version = 2
               AND service_generation = :service_generation
               AND state = :source_state
               AND session_action = 'CREATE'
               AND recovery_disposition = 'NONE'
               AND row_version = :old_row_version
               AND stop_requested_at_utc IS NULL
               AND stop_requested_at_seconds IS NULL
               AND stop_requested_at_nanos IS NULL
               AND ended_at_utc IS NULL
               AND ended_at_seconds IS NULL
               AND ended_at_nanos IS NULL
               AND exit_code IS NULL",
            named_params! {
                ":process_id": process_id,
                ":lease_id": lease_id,
                ":session_id": session_id,
                ":execution_request_id": execution_request_id,
                ":service_generation": lease_gen,
                ":source_state": source_state,
                ":stop_requested_at_utc": now_ts.wire,
                ":stop_requested_at_seconds": now_ts.seconds,
                ":stop_requested_at_nanos": now_ts.nanos,
                ":old_row_version": old_row_i64,
                ":new_row_version": new_row_i64,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if rows != 1 {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok(())
}

pub(super) fn update_session_revisions(
    transaction: &Transaction<'_>,
    session_id: &str,
    lease_id: &str,
    lease_gen: i64,
    new_row_version: u64,
) -> Result<(), StoreError> {
    let new_row_i64 =
        i64::try_from(new_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let rows = transaction
        .execute(
            "INSERT INTO lease_session_revisions (
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             ) SELECT
                ls.session_id, ls.lease_id, ls.service_generation, ls.state, ls.reconnect_permitted,
                ls.session_binding_digest, ls.observed_fencing_generation, ls.row_version,
                ls.created_at_utc, ls.created_at_seconds, ls.created_at_nanos,
                NULL, NULL, NULL, NULL
             FROM lease_sessions ls
             WHERE ls.session_id = :session_id
               AND ls.lease_id = :lease_id
               AND ls.service_generation = :service_generation
               AND ls.state = 'CLOSING'
               AND ls.row_version = :expected_row_version",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
                ":expected_row_version": new_row_i64,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if rows != 1 {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn update_process_revisions(
    transaction: &Transaction<'_>,
    process_id: &str,
    session_id: &str,
    lease_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    new_process_row_version: u64,
    new_session_row_version: u64,
) -> Result<(), StoreError> {
    let new_proc_row_i64 =
        i64::try_from(new_process_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_sess_row_i64 =
        i64::try_from(new_session_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let rows = transaction
        .execute(
            "INSERT INTO lease_process_revisions (
                process_id, lease_id, service_generation, state, process_id_number,
                execution_handle, worker_identity, observed_fencing_generation,
                launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
                started_at_utc, started_at_seconds, started_at_nanos,
                stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code,
                record_format_version, execution_request_id, execution_request_digest,
                session_id, session_row_version, session_action, row_version,
                harness_digest, config_digest, protocol_digest, protocol_version,
                process_boot_identity, process_start_ticks, executable_digest,
                executable_device, executable_inode, cgroup_digest,
                heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                heartbeat_monotonic_nanos, heartbeat_service_generation,
                exit_class, recovery_disposition
             ) SELECT
                lp.process_id, lp.lease_id, lp.service_generation, lp.state, lp.process_id_number,
                lp.execution_handle, lp.worker_identity, lp.observed_fencing_generation,
                lp.launch_intent_at_utc, lp.launch_intent_at_seconds, lp.launch_intent_at_nanos,
                lp.started_at_utc, lp.started_at_seconds, lp.started_at_nanos,
                lp.stop_requested_at_utc, lp.stop_requested_at_seconds, lp.stop_requested_at_nanos,
                NULL, NULL, NULL, lp.exit_code,
                lp.record_format_version, lp.execution_request_id, lp.execution_request_digest,
                lp.session_id, :new_session_row_version, lp.session_action, lp.row_version,
                lp.harness_digest, lp.config_digest, lp.protocol_digest, lp.protocol_version,
                lp.process_boot_identity, lp.process_start_ticks, lp.executable_digest,
                lp.executable_device, lp.executable_inode, lp.cgroup_digest,
                lp.heartbeat_at_utc, lp.heartbeat_at_seconds, lp.heartbeat_at_nanos,
                lp.heartbeat_monotonic_nanos, lp.heartbeat_service_generation,
                lp.exit_class, lp.recovery_disposition
             FROM lease_processes lp
             WHERE lp.process_id = :process_id
               AND lp.lease_id = :lease_id
               AND lp.session_id = :session_id
               AND lp.execution_request_id = :execution_request_id
               AND lp.service_generation = :service_generation
               AND lp.state = 'STOPPING'
               AND lp.row_version = :expected_row_version",
            named_params! {
                ":process_id": process_id,
                ":lease_id": lease_id,
                ":session_id": session_id,
                ":execution_request_id": execution_request_id,
                ":service_generation": lease_gen,
                ":expected_row_version": new_proc_row_i64,
                ":new_session_row_version": new_sess_row_i64,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;

    if rows != 1 {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok(())
}
