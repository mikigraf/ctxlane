use rusqlite::{OptionalExtension, Transaction, named_params};

use crate::automation::lease::ServiceClockGeneration;

use super::super::super::{
    StoreError, load, load_parse,
    process_journal_types::{CommittedStop, exit::VerifiedProcessExit},
    records,
};

use super::validate;

mod process;
use self::process::check_exact_process_row;

mod revisions;
use self::revisions::check_exact_revisions;

mod evidence;
use self::evidence::check_exact_exit_evidence;

type SessionCheckResult = (
    String,
    String,
    i64,
    Option<String>,
    i64,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    i64,
);

type ProcessCheckResult = (
    String,
    String,
    String,
    String,
    i64,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

pub(super) enum ReplayClassification {
    Exact {
        persisted_lease_row_version: u64,
        persisted_session_row_version: u64,
        persisted_process_row_version: u64,
        released_count: u64,
    },
    NotRecorded,
}

pub(super) fn classify_replay(
    transaction: &Transaction<'_>,
    stop: &CommittedStop,
    proof: &VerifiedProcessExit,
    service_generation: ServiceClockGeneration,
) -> Result<ReplayClassification, StoreError> {
    let lease_id_str = proof.lease_id();
    let session_id = proof.session_id();
    let process_id = proof.process_id();
    let execution_request_id = proof.execution_request_id();

    if stop.lease() != lease_id_str
        || stop.session() != session_id
        || stop.process() != process_id
        || stop.execution_request() != execution_request_id
    {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if stop.committed_lease_row_version() != proof.committed_lease_row_version() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if stop.session_row_version() != proof.session_row_version() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if stop.process_row_version() != proof.process_row_version() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if stop.observed_fencing_generation() != proof.observed_fencing_generation() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if proof.service_generation() != service_generation {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if stop.service_generation() != service_generation {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let lease_gen =
        i64::try_from(service_generation.get()).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let Some(loaded) = load::lease_by_id(transaction, lease_id_str)? else {
        return Err(StoreError::ConcurrentMutation);
    };

    if proof.monotonic_nanos() < loaded.snapshot.monotonic_high_water().as_nanoseconds() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let wall_ts = proof.wall_timestamp();
    let expected_proof_timestamp = records::StoredTimestamp::from_utc(&wall_ts)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let expected_session_row = proof
        .session_row_version()
        .checked_add(1)
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let expected_process_row = proof
        .process_row_version()
        .checked_add(1)
        .ok_or(StoreError::IntegrityCheckFailed)?;

    if let Some(exact) = check_exact_replay(
        transaction,
        lease_id_str,
        session_id,
        process_id,
        execution_request_id,
        lease_gen,
        proof,
        &loaded,
        &expected_proof_timestamp,
        expected_session_row,
        expected_process_row,
    )? {
        return Ok(exact);
    }

    if check_pristine_predecessor(
        transaction,
        lease_id_str,
        session_id,
        process_id,
        execution_request_id,
        &loaded,
        stop,
        proof,
        service_generation,
    )? {
        return Ok(ReplayClassification::NotRecorded);
    }

    Err(StoreError::RecoveryRequired)
}

#[allow(clippy::too_many_arguments)]
fn check_exact_replay(
    transaction: &Transaction<'_>,
    lease_id_str: &str,
    session_id: &str,
    process_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    proof: &VerifiedProcessExit,
    loaded: &load::LoadedLease,
    expected_proof_timestamp: &records::StoredTimestamp,
    expected_session_row: u64,
    expected_process_row: u64,
) -> Result<Option<ReplayClassification>, StoreError> {
    let expected_lease_row = proof
        .committed_lease_row_version()
        .checked_add(1)
        .ok_or(StoreError::IntegrityCheckFailed)?;

    if loaded.row_version != expected_lease_row {
        return Ok(None);
    }

    if loaded.origin_generation.get()
        != u64::try_from(lease_gen).map_err(|_| StoreError::IntegrityCheckFailed)?
    {
        return Ok(None);
    }

    if loaded.recovery_state != load_parse::RecoveryState::None {
        return Ok(None);
    }

    if loaded.quarantined {
        return Ok(None);
    }

    let (crate::automation::lease::PersistedLeaseState::Closed { authority, .. }
    | crate::automation::lease::PersistedLeaseState::Revoked { authority, .. }
    | crate::automation::lease::PersistedLeaseState::Expired { authority, .. }) =
        loaded.snapshot.persisted_state()
    else {
        return Ok(None);
    };

    if authority.fencing_generation().get() != proof.observed_fencing_generation().get() {
        return Ok(None);
    }

    let session_row_i64 =
        i64::try_from(expected_session_row).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let process_row_i64 =
        i64::try_from(expected_process_row).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let session_check: Option<SessionCheckResult> = transaction
        .query_row(
            "SELECT session_id, state, row_version, session_binding_digest,
                    observed_fencing_generation, closed_at_utc, closed_at_seconds, closed_at_nanos,
                    closed_disposition, reconnect_permitted
             FROM lease_sessions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND row_version = :expected_row",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id_str,
                ":service_generation": lease_gen,
                ":expected_row": session_row_i64,
            },
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get(9)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let process_check: Option<ProcessCheckResult> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, state, row_version,
                    ended_at_utc, ended_at_seconds, ended_at_nanos, exit_class
             FROM lease_processes
             WHERE process_id = :process_id AND service_generation = :service_generation
             AND record_format_version = 2 AND row_version = :expected_row",
            named_params! {
                ":process_id": process_id,
                ":service_generation": lease_gen,
                ":expected_row": process_row_i64,
            },
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let Some((
        sess_id,
        sess_state,
        sess_row,
        sess_binding,
        sess_fence,
        sess_closed_utc,
        sess_closed_sec,
        sess_closed_nano,
        sess_closed_disp,
        sess_reconnect,
    )) = session_check
    else {
        return Ok(None);
    };

    let Some((
        proc_lease,
        proc_session,
        proc_request,
        proc_state,
        proc_row,
        proc_ended_utc,
        proc_ended_sec,
        proc_ended_nano,
        proc_exit_class,
    )) = process_check
    else {
        return Ok(None);
    };

    if sess_id != session_id
        || sess_state != "CLOSED"
        || sess_row != session_row_i64
        || sess_binding != proof.session_binding_digest().map(|d| d.to_string())
        || sess_fence
            != i64::try_from(proof.observed_fencing_generation().get())
                .map_err(|_| StoreError::IntegrityCheckFailed)?
        || sess_reconnect != 0
    {
        return Ok(None);
    }

    if let (Some(utc), Some(secs), Some(nanos)) =
        (sess_closed_utc.as_ref(), sess_closed_sec, sess_closed_nano)
    {
        if utc != expected_proof_timestamp.wire
            || secs != expected_proof_timestamp.seconds
            || nanos != expected_proof_timestamp.nanos
        {
            return Ok(None);
        }
    } else {
        return Ok(None);
    }

    let expected_disposition = match loaded.snapshot.persisted_state() {
        crate::automation::lease::PersistedLeaseState::Closed {
            reason: crate::automation::contracts::LeaseReasonCode::Completed,
            ..
        } => "GRACEFUL",
        crate::automation::lease::PersistedLeaseState::Closed {
            reason: crate::automation::contracts::LeaseReasonCode::WorkerFailed,
            ..
        }
        | crate::automation::lease::PersistedLeaseState::Revoked { .. }
        | crate::automation::lease::PersistedLeaseState::Expired { .. } => "LEASE_TERMINAL",
        _ => return Ok(None),
    };

    if sess_closed_disp.as_deref() != Some(expected_disposition) {
        return Ok(None);
    }

    if proc_lease != lease_id_str
        || proc_session != session_id
        || proc_request != execution_request_id
        || proc_state != "EXITED"
        || proc_row != process_row_i64
        || proc_exit_class.as_deref() != Some(proof.exit_class().as_str())
    {
        return Ok(None);
    }

    if let (Some(utc), Some(secs), Some(nanos)) =
        (proc_ended_utc.as_ref(), proc_ended_sec, proc_ended_nano)
    {
        if utc != expected_proof_timestamp.wire
            || secs != expected_proof_timestamp.seconds
            || nanos != expected_proof_timestamp.nanos
        {
            return Ok(None);
        }
    } else {
        return Ok(None);
    }

    if !check_exact_process_row(
        transaction,
        lease_id_str,
        session_id,
        process_id,
        execution_request_id,
        lease_gen,
        proof,
        expected_proof_timestamp,
        expected_process_row,
    )? {
        return Ok(None);
    }

    if !check_exact_revisions(
        transaction,
        lease_id_str,
        session_id,
        process_id,
        proof.service_generation(),
        expected_session_row,
        expected_process_row,
        proof,
        expected_proof_timestamp,
    )? {
        return Ok(None);
    }

    if !check_exact_exit_evidence(
        transaction,
        lease_id_str,
        session_id,
        process_id,
        execution_request_id,
        proof.service_generation(),
        proof,
        loaded,
        expected_proof_timestamp,
        expected_session_row,
        expected_process_row,
    )? {
        return Ok(None);
    }

    let released_count: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations
             WHERE lease_id = :lease_id AND state = 'RELEASED'
             AND released_at_utc = :released_utc
             AND released_at_seconds = :released_sec
             AND released_at_nanos = :released_nano
             AND capacity_dimension IN ('profile', 'provider', 'caller', 'host')",
            named_params! {
                ":lease_id": lease_id_str,
                ":released_utc": expected_proof_timestamp.wire,
                ":released_sec": expected_proof_timestamp.seconds,
                ":released_nano": expected_proof_timestamp.nanos,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let released_u64 =
        u64::try_from(released_count).map_err(|_| StoreError::IntegrityCheckFailed)?;

    Ok(Some(ReplayClassification::Exact {
        persisted_lease_row_version: expected_lease_row,
        persisted_session_row_version: expected_session_row,
        persisted_process_row_version: expected_process_row,
        released_count: released_u64,
    }))
}

#[allow(clippy::too_many_arguments)]
fn check_pristine_predecessor(
    transaction: &Transaction<'_>,
    lease_id_str: &str,
    session_id: &str,
    process_id: &str,
    execution_request_id: &str,
    loaded: &load::LoadedLease,
    stop: &CommittedStop,
    proof: &VerifiedProcessExit,
    service_generation: ServiceClockGeneration,
) -> Result<bool, StoreError> {
    if loaded.row_version != proof.committed_lease_row_version() {
        return Ok(false);
    }

    validate::validate_proof_and_lease(transaction, loaded, stop, proof, service_generation)?;

    let lease_gen =
        i64::try_from(service_generation.get()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let session_row_i64 =
        i64::try_from(proof.session_row_version()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let process_row_i64 =
        i64::try_from(proof.process_row_version()).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let session_pred: Option<(String, String, i64)> = transaction
        .query_row(
            "SELECT session_id, state, row_version FROM lease_sessions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation
             AND row_version = :expected_row",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id_str,
                ":service_generation": lease_gen,
                ":expected_row": session_row_i64,
            },
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let process_pred: Option<(String, String, String, String, i64)> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, state, row_version
             FROM lease_processes
             WHERE process_id = :process_id AND service_generation = :service_generation
             AND record_format_version = 2
             AND row_version = :expected_row",
            named_params! {
                ":process_id": process_id,
                ":service_generation": lease_gen,
                ":expected_row": process_row_i64,
            },
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let Some((sess_id, sess_state, sess_row)) = session_pred else {
        return Ok(false);
    };

    let Some((proc_lease, proc_session, proc_request, proc_state, proc_row)) = process_pred else {
        return Ok(false);
    };

    if sess_id != session_id
        || sess_state != "CLOSING"
        || sess_row != session_row_i64
        || proc_lease != lease_id_str
        || proc_session != session_id
        || proc_request != execution_request_id
        || proc_state != "STOPPING"
        || proc_row != process_row_i64
    {
        return Ok(false);
    }

    let session_revisions_next: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM lease_session_revisions
             WHERE session_id = :session_id AND lease_id = :lease_id
             AND service_generation = :service_generation AND row_version > :row",
            named_params! {
                ":session_id": session_id,
                ":lease_id": lease_id_str,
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
                ":lease_id": lease_id_str,
                ":service_generation": lease_gen,
                ":row": process_row_i64,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if process_revisions_next != 0 {
        return Ok(false);
    }

    let process_event_count: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM process_event_details ped
             JOIN audit_events ae ON ped.audit_event_id = ae.audit_event_id
             WHERE ped.lease_id = :lease_id AND ped.process_id = :process_id
             AND ped.session_id = :session_id AND ped.execution_request_id = :execution_request_id
             AND ae.event_type = 'process.exited'",
            named_params! {
                ":lease_id": lease_id_str,
                ":process_id": process_id,
                ":session_id": session_id,
                ":execution_request_id": execution_request_id,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if process_event_count != 0 {
        return Ok(false);
    }

    let capacity_check: (i64, i64) = transaction
        .query_row(
            "SELECT COUNT(*), COUNT(DISTINCT capacity_dimension) FROM capacity_reservations
             WHERE lease_id = :lease_id AND state = 'HELD'
             AND released_at_utc IS NULL
             AND released_at_seconds IS NULL
             AND released_at_nanos IS NULL
             AND capacity_dimension IN ('profile', 'provider', 'caller', 'host')",
            named_params! {
                ":lease_id": lease_id_str,
            },
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if capacity_check.0 != 4 || capacity_check.1 != 4 {
        return Ok(false);
    }

    let extra_capacity: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM capacity_reservations
             WHERE lease_id = :lease_id
             AND (state != 'HELD'
              OR released_at_utc IS NOT NULL
              OR released_at_seconds IS NOT NULL
              OR released_at_nanos IS NOT NULL
              OR capacity_dimension NOT IN ('profile', 'provider', 'caller', 'host'))",
            named_params! {
                ":lease_id": lease_id_str,
            },
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if extra_capacity != 0 {
        return Ok(false);
    }

    Ok(true)
}
