use rusqlite::{OptionalExtension, Transaction, named_params};

use crate::automation::{contracts::LeaseStatus, lease::ServiceClockGeneration};

use crate::automation::store::{
    StoreError, load, load_parse, process_journal_types::exit::VerifiedProcessExit,
};

struct SessionProjection {
    lease_id: String,
    state: String,
    row_version: i64,
    service_generation: i64,
    reconnect_permitted: i64,
    observed_fencing_generation: i64,
    session_binding_digest: Option<String>,
    closed_at_utc: Option<String>,
    closed_at_seconds: Option<i64>,
    closed_at_nanos: Option<i64>,
    closed_disposition: Option<String>,
}

struct ProcessProjection {
    lease_id: String,
    session_id: String,
    execution_request_id: String,
    state: String,
    row_version: i64,
    service_generation: i64,
    record_format_version: i64,
    observed_fencing_generation: i64,
    recovery_disposition: String,
    process_id_number: Option<i64>,
    process_boot_identity: Option<String>,
    process_start_ticks: Option<i64>,
    executable_digest: Option<String>,
    executable_device: Option<i64>,
    executable_inode: Option<i64>,
    cgroup_digest: Option<String>,
    started_at_utc: Option<String>,
    started_at_seconds: Option<i64>,
    started_at_nanos: Option<i64>,
    stop_requested_at_utc: Option<String>,
    stop_requested_at_seconds: Option<i64>,
    stop_requested_at_nanos: Option<i64>,
    heartbeat_at_utc: Option<String>,
    heartbeat_at_seconds: Option<i64>,
    heartbeat_at_nanos: Option<i64>,
    heartbeat_monotonic_nanos: Option<Vec<u8>>,
    heartbeat_service_generation: Option<i64>,
    ended_at_utc: Option<String>,
    ended_at_seconds: Option<i64>,
    ended_at_nanos: Option<i64>,
    exit_code: Option<i64>,
    exit_class: Option<String>,
}

fn validate_optional_timestamp(
    utc: Option<&String>,
    secs: Option<&i64>,
    nanos: Option<&i64>,
) -> Result<Option<()>, StoreError> {
    match (utc, secs, nanos) {
        (None, None, None) => Ok(None),
        (Some(utc_str), Some(secs_val), Some(nanos_val)) => {
            let utc_ts = crate::automation::contracts::UtcTimestamp::parse(utc_str)
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
            let stored = super::super::super::records::StoredTimestamp::from_utc(&utc_ts)
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
            if stored.wire == utc_str && stored.seconds == *secs_val && stored.nanos == *nanos_val {
                Ok(Some(()))
            } else {
                Err(StoreError::IntegrityCheckFailed)
            }
        }
        _ => Err(StoreError::IntegrityCheckFailed),
    }
}

pub(super) fn validate_proof_and_lease(
    transaction: &Transaction<'_>,
    loaded: &load::LoadedLease,
    stop: &super::super::super::process_journal_types::CommittedStop,
    proof: &VerifiedProcessExit,
    expected_service_generation: ServiceClockGeneration,
) -> Result<(), StoreError> {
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
        return Err(StoreError::ConcurrentMutation);
    }

    if stop.session_row_version() != proof.session_row_version() {
        return Err(StoreError::ConcurrentMutation);
    }

    if stop.process_row_version() != proof.process_row_version() {
        return Err(StoreError::ConcurrentMutation);
    }

    if stop.observed_fencing_generation() != proof.observed_fencing_generation() {
        return Err(StoreError::ConcurrentMutation);
    }

    if loaded.origin_generation != expected_service_generation {
        return Err(StoreError::ConcurrentMutation);
    }

    if proof.service_generation() != expected_service_generation {
        return Err(StoreError::ConcurrentMutation);
    }

    if stop.service_generation() != expected_service_generation {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let (crate::automation::lease::PersistedLeaseState::Closed { authority, .. }
    | crate::automation::lease::PersistedLeaseState::Revoked { authority, .. }
    | crate::automation::lease::PersistedLeaseState::Expired { authority, .. }) =
        loaded.snapshot.persisted_state()
    else {
        return Err(StoreError::IntegrityCheckFailed);
    };

    let authority_fence = authority.fencing_generation().get();
    if authority_fence != proof.observed_fencing_generation().get() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if loaded.row_version != proof.committed_lease_row_version() {
        return Err(StoreError::ConcurrentMutation);
    }

    if !matches!(
        loaded.lease.status(),
        LeaseStatus::Closed | LeaseStatus::Revoked | LeaseStatus::Expired
    ) {
        return Err(StoreError::InvalidTransition);
    }

    if !matches!(loaded.recovery_state, load_parse::RecoveryState::None) {
        return Err(StoreError::InvalidTransition);
    }

    if loaded.quarantined {
        return Err(StoreError::InvalidTransition);
    }

    let lease_gen = i64::try_from(loaded.origin_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let session_result: Option<SessionProjection> = transaction
        .query_row(
            "SELECT lease_id, state, row_version, service_generation, reconnect_permitted,
                    observed_fencing_generation, session_binding_digest, closed_at_utc,
                    closed_at_seconds, closed_at_nanos, closed_disposition
             FROM lease_sessions
             WHERE session_id = :session_id",
            named_params! { ":session_id": session_id },
            |row| {
                Ok(SessionProjection {
                    lease_id: row.get(0)?,
                    state: row.get(1)?,
                    row_version: row.get(2)?,
                    service_generation: row.get(3)?,
                    reconnect_permitted: row.get(4)?,
                    observed_fencing_generation: row.get(5)?,
                    session_binding_digest: row.get(6)?,
                    closed_at_utc: row.get(7)?,
                    closed_at_seconds: row.get(8)?,
                    closed_at_nanos: row.get(9)?,
                    closed_disposition: row.get(10)?,
                })
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (
        sess_lease,
        sess_state,
        sess_row,
        sess_gen,
        sess_reconnect,
        sess_fence,
        sess_binding,
        sess_closed_utc,
        sess_closed_secs,
        sess_closed_nanos,
        sess_closed_disp,
    ) = session_result
        .map(|proj| {
            (
                proj.lease_id,
                proj.state,
                proj.row_version,
                proj.service_generation,
                proj.reconnect_permitted,
                proj.observed_fencing_generation,
                proj.session_binding_digest,
                proj.closed_at_utc,
                proj.closed_at_seconds,
                proj.closed_at_nanos,
                proj.closed_disposition,
            )
        })
        .ok_or(StoreError::ConcurrentMutation)?;

    if sess_lease != lease_id_str {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if sess_state != "CLOSING" {
        return Err(StoreError::ConcurrentMutation);
    }

    if sess_row
        != i64::try_from(proof.session_row_version())
            .map_err(|_| StoreError::IntegrityCheckFailed)?
    {
        return Err(StoreError::ConcurrentMutation);
    }

    if sess_gen != lease_gen {
        return Err(StoreError::ConcurrentMutation);
    }

    if sess_reconnect != 0 {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let sess_fence_u64 = u64::try_from(sess_fence).map_err(|_| StoreError::IntegrityCheckFailed)?;
    if sess_fence_u64 != proof.observed_fencing_generation().get() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if sess_closed_utc.is_some()
        || sess_closed_secs.is_some()
        || sess_closed_nanos.is_some()
        || sess_closed_disp.is_some()
    {
        return Err(StoreError::ConcurrentMutation);
    }

    match (&sess_binding, proof.session_binding_digest()) {
        (None, Some(_)) | (Some(_), None) => return Err(StoreError::IntegrityCheckFailed),
        (Some(binding), Some(proof_binding)) => {
            if binding != &proof_binding.to_string() {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        (None, None) => {}
    }

    let process_result: Option<ProcessProjection> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, state, row_version,
                    service_generation, record_format_version, observed_fencing_generation,
                    recovery_disposition, process_id_number, process_boot_identity, process_start_ticks,
                    executable_digest, executable_device, executable_inode, cgroup_digest,
                    started_at_utc, started_at_seconds, started_at_nanos,
                    stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                    heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                    heartbeat_monotonic_nanos, heartbeat_service_generation,
                    ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code, exit_class
             FROM lease_processes
             WHERE process_id = :process_id",
            named_params! { ":process_id": process_id },
            |row| {
                Ok(ProcessProjection {
                    lease_id: row.get(0)?,
                    session_id: row.get(1)?,
                    execution_request_id: row.get(2)?,
                    state: row.get(3)?,
                    row_version: row.get(4)?,
                    service_generation: row.get(5)?,
                    record_format_version: row.get(6)?,
                    observed_fencing_generation: row.get(7)?,
                    recovery_disposition: row.get(8)?,
                    process_id_number: row.get(9)?,
                    process_boot_identity: row.get(10)?,
                    process_start_ticks: row.get(11)?,
                    executable_digest: row.get(12)?,
                    executable_device: row.get(13)?,
                    executable_inode: row.get(14)?,
                    cgroup_digest: row.get(15)?,
                    started_at_utc: row.get(16)?,
                    started_at_seconds: row.get(17)?,
                    started_at_nanos: row.get(18)?,
                    stop_requested_at_utc: row.get(19)?,
                    stop_requested_at_seconds: row.get(20)?,
                    stop_requested_at_nanos: row.get(21)?,
                    heartbeat_at_utc: row.get(22)?,
                    heartbeat_at_seconds: row.get(23)?,
                    heartbeat_at_nanos: row.get(24)?,
                    heartbeat_monotonic_nanos: row.get(25)?,
                    heartbeat_service_generation: row.get(26)?,
                    ended_at_utc: row.get(27)?,
                    ended_at_seconds: row.get(28)?,
                    ended_at_nanos: row.get(29)?,
                    exit_code: row.get(30)?,
                    exit_class: row.get(31)?,
                })
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (
        proc_lease,
        proc_session,
        proc_request,
        proc_state,
        proc_row,
        proc_gen,
        proc_fmt,
        proc_fence,
        proc_recovery,
        proc_pid_number,
        proc_boot_id,
        proc_start_ticks,
        proc_exe_digest,
        proc_exe_device,
        proc_exe_inode,
        proc_cgroup,
        proc_started_utc,
        proc_started_secs,
        proc_started_nanos,
        proc_stop_utc,
        proc_stop_secs,
        proc_stop_nanos,
        proc_hb_utc,
        proc_hb_secs,
        proc_hb_nanos,
        proc_hb_mono,
        proc_hb_gen,
        proc_ended_utc,
        proc_ended_secs,
        proc_ended_nanos,
        proc_exit_code,
        proc_exit_class,
    ) = process_result
        .map(|proj| {
            (
                proj.lease_id,
                proj.session_id,
                proj.execution_request_id,
                proj.state,
                proj.row_version,
                proj.service_generation,
                proj.record_format_version,
                proj.observed_fencing_generation,
                proj.recovery_disposition,
                proj.process_id_number,
                proj.process_boot_identity,
                proj.process_start_ticks,
                proj.executable_digest,
                proj.executable_device,
                proj.executable_inode,
                proj.cgroup_digest,
                proj.started_at_utc,
                proj.started_at_seconds,
                proj.started_at_nanos,
                proj.stop_requested_at_utc,
                proj.stop_requested_at_seconds,
                proj.stop_requested_at_nanos,
                proj.heartbeat_at_utc,
                proj.heartbeat_at_seconds,
                proj.heartbeat_at_nanos,
                proj.heartbeat_monotonic_nanos,
                proj.heartbeat_service_generation,
                proj.ended_at_utc,
                proj.ended_at_seconds,
                proj.ended_at_nanos,
                proj.exit_code,
                proj.exit_class,
            )
        })
        .ok_or(StoreError::ConcurrentMutation)?;

    if proc_lease != lease_id_str
        || proc_session != session_id
        || proc_request != execution_request_id
    {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if proc_state != "STOPPING" {
        return Err(StoreError::ConcurrentMutation);
    }

    if proc_row
        != i64::try_from(proof.process_row_version())
            .map_err(|_| StoreError::IntegrityCheckFailed)?
    {
        return Err(StoreError::ConcurrentMutation);
    }

    if proc_gen != lease_gen {
        return Err(StoreError::ConcurrentMutation);
    }

    if proc_fmt != 2 {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let proc_fence_u64 = u64::try_from(proc_fence).map_err(|_| StoreError::IntegrityCheckFailed)?;
    if proc_fence_u64 != proof.observed_fencing_generation().get() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if proc_recovery != "NONE" {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if let Some(pid_num) = proc_pid_number {
        if pid_num <= 0 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let pid_u64 = u64::try_from(pid_num).map_err(|_| StoreError::IntegrityCheckFailed)?;
        if pid_u64 != proof.process_pid() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }

    validate_optional_timestamp(
        proc_stop_utc.as_ref(),
        proc_stop_secs.as_ref(),
        proc_stop_nanos.as_ref(),
    )?
    .ok_or(StoreError::IntegrityCheckFailed)?;

    if proc_stop_utc.is_none() || proc_stop_secs.is_none() || proc_stop_nanos.is_none() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    match (&sess_binding, proof.session_binding_digest()) {
        (None, None) => {
            if proc_started_utc.is_some()
                || proc_started_secs.is_some()
                || proc_started_nanos.is_some()
                || proc_hb_utc.is_some()
                || proc_hb_secs.is_some()
                || proc_hb_nanos.is_some()
                || proc_hb_mono.is_some()
                || proc_hb_gen.is_some()
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        (Some(_), Some(_)) => {
            validate_optional_timestamp(
                proc_started_utc.as_ref(),
                proc_started_secs.as_ref(),
                proc_started_nanos.as_ref(),
            )?
            .ok_or(StoreError::IntegrityCheckFailed)?;

            match (
                proof.heartbeat_at_utc(),
                proof.heartbeat_at_seconds(),
                proof.heartbeat_at_nanos(),
                proof.heartbeat_monotonic_nanos(),
                proof.heartbeat_service_generation(),
            ) {
                (None, None, None, None, None) => {
                    if proc_hb_utc.is_some()
                        || proc_hb_secs.is_some()
                        || proc_hb_nanos.is_some()
                        || proc_hb_mono.is_some()
                        || proc_hb_gen.is_some()
                    {
                        return Err(StoreError::IntegrityCheckFailed);
                    }
                }
                (
                    Some(proof_utc),
                    Some(proof_secs),
                    Some(proof_nanos),
                    Some(proof_mono),
                    Some(proof_gen),
                ) => {
                    validate_optional_timestamp(
                        proc_hb_utc.as_ref(),
                        proc_hb_secs.as_ref(),
                        proc_hb_nanos.as_ref(),
                    )?
                    .ok_or(StoreError::IntegrityCheckFailed)?;

                    let proof_ts =
                        super::super::super::records::StoredTimestamp::from_utc(&proof_utc)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?;

                    if proc_hb_utc != Some(proof_ts.wire.to_owned()) {
                        return Err(StoreError::IntegrityCheckFailed);
                    }
                    if proc_hb_secs != Some(proof_ts.seconds) {
                        return Err(StoreError::IntegrityCheckFailed);
                    }
                    if proc_hb_nanos != Some(proof_ts.nanos) {
                        return Err(StoreError::IntegrityCheckFailed);
                    }
                    if proof_secs != proof_ts.seconds || proof_nanos != proof_ts.nanos {
                        return Err(StoreError::IntegrityCheckFailed);
                    }

                    let proof_mono_bytes = proof_mono.to_be_bytes();
                    if proc_hb_mono.as_deref() != Some(proof_mono_bytes.as_slice()) {
                        return Err(StoreError::IntegrityCheckFailed);
                    }

                    if proc_hb_gen != Some(proof_gen) {
                        return Err(StoreError::IntegrityCheckFailed);
                    }
                }
                _ => return Err(StoreError::IntegrityCheckFailed),
            }
        }
        _ => return Err(StoreError::IntegrityCheckFailed),
    }

    if proc_ended_utc.is_some()
        || proc_ended_secs.is_some()
        || proc_ended_nanos.is_some()
        || proc_exit_code.is_some()
        || proc_exit_class.is_some()
    {
        return Err(StoreError::ConcurrentMutation);
    }

    if let Some(boot_id) = proc_boot_id {
        if boot_id != proof.process_boot_identity() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if let Some(start_ticks) = proc_start_ticks {
        let start_ticks_u64 =
            u64::try_from(start_ticks).map_err(|_| StoreError::IntegrityCheckFailed)?;
        if start_ticks_u64 != proof.process_start_ticks() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if let Some(exe_digest) = proc_exe_digest {
        if exe_digest != proof.executable_digest().to_string() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if let Some(exe_device) = proc_exe_device {
        let exe_device_u64 =
            u64::try_from(exe_device).map_err(|_| StoreError::IntegrityCheckFailed)?;
        if exe_device_u64 != proof.executable_device() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if let Some(exe_inode) = proc_exe_inode {
        let exe_inode_u64 =
            u64::try_from(exe_inode).map_err(|_| StoreError::IntegrityCheckFailed)?;
        if exe_inode_u64 != proof.executable_inode() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if let Some(cgroup) = proc_cgroup {
        if cgroup != proof.cgroup_digest().to_string() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if proof.monotonic_nanos() < loaded.snapshot.monotonic_high_water().as_nanoseconds() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    Ok(())
}
