use rusqlite::{OptionalExtension, Transaction, named_params};

use crate::automation::store::StoreError;

type ProcessRow = (String, String, String, i64, i64);
type DeferredProcessRow = (String, String, String, i64, String, String, String, i64);

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_deferred_starting(
    transaction: &Transaction<'_>,
    session_id: &str,
    process_id: &str,
    lease_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    expected_process_row_version: u64,
    boot_identity: &str,
) -> Result<(u64, i64), StoreError> {
    let session_row: Option<(i64, i64)> = transaction
        .query_row(
            "SELECT row_version, observed_fencing_generation FROM lease_sessions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND state = 'OPEN'
             AND reconnect_permitted = 0 AND session_binding_digest IS NULL",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
            },
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (session_row_version, session_fencing_gen) = match session_row {
        Some((rv, fg)) => {
            if rv <= 0 || fg <= 0 {
                return Err(StoreError::ConcurrentMutation);
            }
            let session_version =
                u64::try_from(rv).map_err(|_| StoreError::IntegrityCheckFailed)?;
            (session_version, fg)
        }
        None => return Err(StoreError::ConcurrentMutation),
    };

    let process_check: Option<DeferredProcessRow> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, row_version, state,
                        session_action, recovery_disposition, observed_fencing_generation
                 FROM lease_processes
                 WHERE process_id = :process_id
                 AND record_format_version = 2
                 AND service_generation = :service_generation
                 AND state = 'STARTING'
                 AND session_action = 'CREATE'
                 AND recovery_disposition = 'NONE'
                 AND process_id_number IS NOT NULL
                 AND worker_identity IS NOT NULL
                 AND process_boot_identity = :boot_identity
                 AND process_start_ticks IS NOT NULL
                 AND executable_digest IS NOT NULL
                 AND executable_device IS NOT NULL
                 AND executable_inode IS NOT NULL
                 AND cgroup_digest IS NOT NULL
                 AND started_at_utc IS NULL
                 AND started_at_seconds IS NULL
                 AND started_at_nanos IS NULL
                 AND heartbeat_at_utc IS NULL
                 AND heartbeat_at_seconds IS NULL
                 AND heartbeat_at_nanos IS NULL
                 AND heartbeat_monotonic_nanos IS NULL
                 AND heartbeat_service_generation IS NULL
                 AND exit_class IS NULL
                 AND stop_requested_at_utc IS NULL
                 AND stop_requested_at_seconds IS NULL
                 AND stop_requested_at_nanos IS NULL
                 AND ended_at_utc IS NULL
                 AND ended_at_seconds IS NULL
                 AND ended_at_nanos IS NULL
                 AND exit_code IS NULL",
            named_params! {
                ":process_id": process_id,
                ":service_generation": lease_gen,
                ":boot_identity": boot_identity,
            },
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (proc_lease, proc_session, proc_request, proc_row, _, _, _, proc_fencing_gen) =
        process_check.ok_or(StoreError::ConcurrentMutation)?;

    if proc_lease != lease_id || proc_session != session_id || proc_request != execution_request_id
    {
        return Err(StoreError::ConcurrentMutation);
    }

    let expected_proc_row_i64 = i64::try_from(expected_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if proc_row != expected_proc_row_i64 {
        return Err(StoreError::ConcurrentMutation);
    }

    if proc_fencing_gen != session_fencing_gen {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok((session_row_version, session_fencing_gen))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_deferred_running(
    transaction: &Transaction<'_>,
    session_id: &str,
    process_id: &str,
    lease_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    expected_process_row_version: u64,
    expected_session_row_version: u64,
    expected_fencing_gen: i64,
    boot_identity: &str,
) -> Result<(u64, i64), StoreError> {
    let session_row: Option<(i64, i64)> = transaction
        .query_row(
            "SELECT row_version, observed_fencing_generation FROM lease_sessions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND state = 'OPEN'
             AND reconnect_permitted = 0
             AND session_binding_digest IS NOT NULL",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
            },
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (session_row_version, session_fencing_gen) = match session_row {
        Some((rv, fg)) => {
            if rv <= 0 || fg <= 0 {
                return Err(StoreError::ConcurrentMutation);
            }
            let session_version =
                u64::try_from(rv).map_err(|_| StoreError::IntegrityCheckFailed)?;
            (session_version, fg)
        }
        None => return Err(StoreError::ConcurrentMutation),
    };

    if session_row_version != expected_session_row_version
        || session_fencing_gen != expected_fencing_gen
    {
        return Err(StoreError::ConcurrentMutation);
    }

    let process_check: Option<DeferredProcessRow> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, row_version, state,
                        session_action, recovery_disposition, observed_fencing_generation
                 FROM lease_processes
                 WHERE process_id = :process_id
                 AND record_format_version = 2
                 AND service_generation = :service_generation
                 AND state = 'RUNNING'
                 AND session_action = 'CREATE'
                 AND recovery_disposition = 'NONE'
                 AND process_id_number IS NOT NULL
                 AND worker_identity IS NOT NULL
                 AND process_boot_identity = :boot_identity
                 AND process_start_ticks IS NOT NULL
                 AND executable_digest IS NOT NULL
                 AND executable_device IS NOT NULL
                 AND executable_inode IS NOT NULL
                 AND cgroup_digest IS NOT NULL
                 AND started_at_utc IS NOT NULL
                 AND started_at_seconds IS NOT NULL
                 AND started_at_nanos IS NOT NULL
                 AND heartbeat_at_utc IS NOT NULL
                 AND heartbeat_at_seconds IS NOT NULL
                 AND heartbeat_at_nanos IS NOT NULL
                 AND heartbeat_monotonic_nanos IS NOT NULL
                 AND heartbeat_service_generation IS NOT NULL
                 AND heartbeat_service_generation = :service_generation
                 AND exit_class IS NULL
                 AND stop_requested_at_utc IS NULL
                 AND stop_requested_at_seconds IS NULL
                 AND stop_requested_at_nanos IS NULL
                 AND ended_at_utc IS NULL
                 AND ended_at_seconds IS NULL
                 AND ended_at_nanos IS NULL
                 AND exit_code IS NULL",
            named_params! {
                ":process_id": process_id,
                ":service_generation": lease_gen,
                ":boot_identity": boot_identity,
            },
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (proc_lease, proc_session, proc_request, proc_row, _, _, _, proc_fencing_gen) =
        process_check.ok_or(StoreError::ConcurrentMutation)?;

    if proc_lease != lease_id || proc_session != session_id || proc_request != execution_request_id
    {
        return Err(StoreError::ConcurrentMutation);
    }

    let expected_proc_row_i64 = i64::try_from(expected_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if proc_row != expected_proc_row_i64 {
        return Err(StoreError::ConcurrentMutation);
    }

    if proc_fencing_gen != expected_fencing_gen {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok((session_row_version, proc_fencing_gen))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_immediate_starting(
    transaction: &Transaction<'_>,
    session_id: &str,
    process_id: &str,
    lease_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    expected_process_row_version: u64,
    expected_session_row_version: u64,
    expected_fencing_gen: i64,
    boot_identity: &str,
) -> Result<(), StoreError> {
    let session_row: Option<(i64, i64)> = transaction
        .query_row(
            "SELECT row_version, observed_fencing_generation FROM lease_sessions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND state = 'OPEN'
             AND reconnect_permitted = 0 AND session_binding_digest IS NULL",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
            },
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (session_row_value, session_fencing_gen) =
        session_row.ok_or(StoreError::ConcurrentMutation)?;

    let expected_session_row_i64 = i64::try_from(expected_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if session_row_value != expected_session_row_i64 || session_fencing_gen != expected_fencing_gen
    {
        return Err(StoreError::ConcurrentMutation);
    }

    let process_check: Option<ProcessRow> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, row_version, observed_fencing_generation
             FROM lease_processes
             WHERE process_id = :process_id
             AND record_format_version = 2
             AND service_generation = :service_generation
             AND state = 'STARTING'
             AND session_action = 'CREATE'
             AND recovery_disposition = 'NONE'
             AND process_id_number IS NOT NULL
             AND worker_identity IS NOT NULL
             AND process_boot_identity = :boot_identity
             AND process_start_ticks IS NOT NULL
             AND executable_digest IS NOT NULL
             AND executable_device IS NOT NULL
             AND executable_inode IS NOT NULL
             AND cgroup_digest IS NOT NULL
             AND started_at_utc IS NULL
             AND started_at_seconds IS NULL
             AND started_at_nanos IS NULL
             AND heartbeat_at_utc IS NULL
             AND heartbeat_at_seconds IS NULL
             AND heartbeat_at_nanos IS NULL
             AND heartbeat_monotonic_nanos IS NULL
             AND heartbeat_service_generation IS NULL
             AND exit_class IS NULL
             AND stop_requested_at_utc IS NULL
             AND stop_requested_at_seconds IS NULL
             AND stop_requested_at_nanos IS NULL
             AND ended_at_utc IS NULL
             AND ended_at_seconds IS NULL
             AND ended_at_nanos IS NULL
             AND exit_code IS NULL",
            named_params! {
                ":process_id": process_id,
                ":service_generation": lease_gen,
                ":boot_identity": boot_identity,
            },
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (proc_lease, proc_session, proc_request, proc_row, proc_fencing_gen) =
        process_check.ok_or(StoreError::ConcurrentMutation)?;

    if proc_lease != lease_id || proc_session != session_id || proc_request != execution_request_id
    {
        return Err(StoreError::ConcurrentMutation);
    }

    let expected_proc_row_i64 = i64::try_from(expected_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if proc_row != expected_proc_row_i64 {
        return Err(StoreError::ConcurrentMutation);
    }

    if proc_fencing_gen != expected_fencing_gen {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_immediate_running(
    transaction: &Transaction<'_>,
    session_id: &str,
    process_id: &str,
    lease_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    expected_process_row_version: u64,
    expected_session_row_version: u64,
    expected_fencing_gen: i64,
    boot_identity: &str,
) -> Result<(), StoreError> {
    let session_row: Option<(i64, i64)> = transaction
        .query_row(
            "SELECT row_version, observed_fencing_generation FROM lease_sessions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND state = 'OPEN'
             AND reconnect_permitted = 0
             AND session_binding_digest IS NOT NULL",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id,
                ":service_generation": lease_gen,
            },
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (session_row_value, session_fencing_gen) =
        session_row.ok_or(StoreError::ConcurrentMutation)?;

    let expected_session_row_i64 = i64::try_from(expected_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if session_row_value != expected_session_row_i64 || session_fencing_gen != expected_fencing_gen
    {
        return Err(StoreError::ConcurrentMutation);
    }

    let process_check: Option<ProcessRow> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, row_version, observed_fencing_generation
             FROM lease_processes
             WHERE process_id = :process_id
             AND record_format_version = 2
             AND service_generation = :service_generation
             AND state = 'RUNNING'
             AND session_action = 'CREATE'
             AND recovery_disposition = 'NONE'
             AND process_id_number IS NOT NULL
             AND worker_identity IS NOT NULL
             AND process_boot_identity = :boot_identity
             AND process_start_ticks IS NOT NULL
             AND executable_digest IS NOT NULL
             AND executable_device IS NOT NULL
             AND executable_inode IS NOT NULL
             AND cgroup_digest IS NOT NULL
             AND started_at_utc IS NOT NULL
             AND started_at_seconds IS NOT NULL
             AND started_at_nanos IS NOT NULL
             AND heartbeat_at_utc IS NOT NULL
             AND heartbeat_at_seconds IS NOT NULL
             AND heartbeat_at_nanos IS NOT NULL
             AND heartbeat_monotonic_nanos IS NOT NULL
             AND heartbeat_service_generation IS NOT NULL
             AND heartbeat_service_generation = :service_generation
             AND exit_class IS NULL
             AND stop_requested_at_utc IS NULL
             AND stop_requested_at_seconds IS NULL
             AND stop_requested_at_nanos IS NULL
             AND ended_at_utc IS NULL
             AND ended_at_seconds IS NULL
             AND ended_at_nanos IS NULL
             AND exit_code IS NULL",
            named_params! {
                ":process_id": process_id,
                ":service_generation": lease_gen,
                ":boot_identity": boot_identity,
            },
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (proc_lease, proc_session, proc_request, proc_row, proc_fencing_gen) =
        process_check.ok_or(StoreError::ConcurrentMutation)?;

    if proc_lease != lease_id || proc_session != session_id || proc_request != execution_request_id
    {
        return Err(StoreError::ConcurrentMutation);
    }

    let expected_proc_row_i64 = i64::try_from(expected_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if proc_row != expected_proc_row_i64 {
        return Err(StoreError::ConcurrentMutation);
    }

    if proc_fencing_gen != expected_fencing_gen {
        return Err(StoreError::ConcurrentMutation);
    }

    Ok(())
}
