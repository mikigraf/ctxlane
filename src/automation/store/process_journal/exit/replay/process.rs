use rusqlite::{OptionalExtension, Transaction, named_params};

use super::super::super::super::{
    StoreError, load_parse, process_journal_types::exit::VerifiedProcessExit, records,
};
use crate::automation::contracts::UtcTimestamp;

fn validate_canonical_timestamp(wire: &str, seconds: i64, nanos: i64) -> Result<(), StoreError> {
    let utc = UtcTimestamp::parse(wire).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let reconstructed = records::StoredTimestamp::from_utc(&utc)?;
    if reconstructed.wire != wire
        || reconstructed.seconds != seconds
        || reconstructed.nanos != nanos
    {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}

pub(super) struct ProcessProjection {
    pub(super) lease_id: String,
    pub(super) session_id: String,
    pub(super) execution_request_id: String,
    pub(super) state: String,
    pub(super) row_version: i64,
    pub(super) record_format_version: i64,
    pub(super) process_id_number: Option<i64>,
    pub(super) process_boot_identity: Option<String>,
    pub(super) process_start_ticks: Option<i64>,
    pub(super) executable_digest: Option<String>,
    pub(super) executable_device: Option<i64>,
    pub(super) executable_inode: Option<i64>,
    pub(super) cgroup_digest: Option<String>,
    pub(super) stop_requested_at_utc: Option<String>,
    pub(super) stop_requested_at_seconds: Option<i64>,
    pub(super) stop_requested_at_nanos: Option<i64>,
    pub(super) ended_at_utc: Option<String>,
    pub(super) ended_at_seconds: Option<i64>,
    pub(super) ended_at_nanos: Option<i64>,
    pub(super) exit_class: Option<String>,
    pub(super) exit_code: Option<i64>,
    pub(super) recovery_disposition: Option<String>,
    pub(super) observed_fencing_generation: i64,
    pub(super) started_utc: Option<String>,
    pub(super) started_seconds: Option<i64>,
    pub(super) started_nanos: Option<i64>,
    pub(super) heartbeat_utc: Option<String>,
    pub(super) heartbeat_seconds: Option<i64>,
    pub(super) heartbeat_nanos: Option<i64>,
    pub(super) heartbeat_monotonic_nanos_blob: Option<Vec<u8>>,
    pub(super) heartbeat_service_generation: Option<i64>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_exact_process_row(
    transaction: &Transaction<'_>,
    lease_id_str: &str,
    session_id: &str,
    process_id: &str,
    execution_request_id: &str,
    lease_gen: i64,
    proof: &VerifiedProcessExit,
    expected_proof_timestamp: &records::StoredTimestamp,
    expected_process_row: u64,
) -> Result<bool, StoreError> {
    let process_row_i64 =
        i64::try_from(expected_process_row).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let projection: Option<ProcessProjection> = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, state, row_version,
                    record_format_version, process_id_number,
                    process_boot_identity, process_start_ticks, executable_digest,
                    executable_device, executable_inode, cgroup_digest,
                    stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                    ended_at_utc, ended_at_seconds, ended_at_nanos, exit_class, exit_code,
                    recovery_disposition, observed_fencing_generation, started_at_utc,
                    started_at_seconds, started_at_nanos, heartbeat_at_utc, heartbeat_at_seconds,
                    heartbeat_at_nanos, heartbeat_monotonic_nanos, heartbeat_service_generation
             FROM lease_processes
             WHERE process_id = :process_id AND service_generation = :service_generation
             AND row_version = :expected_row",
            named_params! {
                ":process_id": process_id,
                ":service_generation": lease_gen,
                ":expected_row": process_row_i64,
            },
            |row| {
                Ok(ProcessProjection {
                    lease_id: row.get(0)?,
                    session_id: row.get(1)?,
                    execution_request_id: row.get(2)?,
                    state: row.get(3)?,
                    row_version: row.get(4)?,
                    record_format_version: row.get(5)?,
                    process_id_number: row.get::<_, Option<i64>>(6)?,
                    process_boot_identity: row.get::<_, Option<String>>(7)?,
                    process_start_ticks: row.get::<_, Option<i64>>(8)?,
                    executable_digest: row.get::<_, Option<String>>(9)?,
                    executable_device: row.get::<_, Option<i64>>(10)?,
                    executable_inode: row.get::<_, Option<i64>>(11)?,
                    cgroup_digest: row.get::<_, Option<String>>(12)?,
                    stop_requested_at_utc: row.get::<_, Option<String>>(13)?,
                    stop_requested_at_seconds: row.get::<_, Option<i64>>(14)?,
                    stop_requested_at_nanos: row.get::<_, Option<i64>>(15)?,
                    ended_at_utc: row.get::<_, Option<String>>(16)?,
                    ended_at_seconds: row.get::<_, Option<i64>>(17)?,
                    ended_at_nanos: row.get::<_, Option<i64>>(18)?,
                    exit_class: row.get::<_, Option<String>>(19)?,
                    exit_code: row.get::<_, Option<i64>>(20)?,
                    recovery_disposition: row.get::<_, Option<String>>(21)?,
                    observed_fencing_generation: row.get(22)?,
                    started_utc: row.get::<_, Option<String>>(23)?,
                    started_seconds: row.get::<_, Option<i64>>(24)?,
                    started_nanos: row.get::<_, Option<i64>>(25)?,
                    heartbeat_utc: row.get::<_, Option<String>>(26)?,
                    heartbeat_seconds: row.get::<_, Option<i64>>(27)?,
                    heartbeat_nanos: row.get::<_, Option<i64>>(28)?,
                    heartbeat_monotonic_nanos_blob: row.get::<_, Option<Vec<u8>>>(29)?,
                    heartbeat_service_generation: row.get::<_, Option<i64>>(30)?,
                })
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let Some(proj) = projection else {
        return Ok(false);
    };

    if proj.lease_id != lease_id_str
        || proj.session_id != session_id
        || proj.execution_request_id != execution_request_id
        || proj.state != "EXITED"
        || proj.row_version != process_row_i64
        || proj.record_format_version != 2
    {
        return Ok(false);
    }

    if proj.recovery_disposition.as_deref() != Some("NONE") {
        return Ok(false);
    }

    if proj.observed_fencing_generation
        != i64::try_from(proof.observed_fencing_generation().get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?
    {
        return Ok(false);
    }

    let pid = match proj.process_id_number {
        Some(pid_val) => {
            let checked_pid =
                u64::try_from(pid_val).map_err(|_| StoreError::IntegrityCheckFailed)?;
            if checked_pid == 0 {
                return Ok(false);
            }
            checked_pid
        }
        None => return Ok(false),
    };

    if pid != proof.process_pid() {
        return Ok(false);
    }

    let Some(boot_id) = proj.process_boot_identity else {
        return Ok(false);
    };

    if boot_id != proof.process_boot_identity() {
        return Ok(false);
    }

    let start_ticks = match proj.process_start_ticks {
        Some(st) => u64::try_from(st).map_err(|_| StoreError::IntegrityCheckFailed)?,
        None => return Ok(false),
    };

    if start_ticks != proof.process_start_ticks() {
        return Ok(false);
    }

    let Some(exec_digest) = proj.executable_digest else {
        return Ok(false);
    };

    if exec_digest != proof.executable_digest().to_string() {
        return Ok(false);
    }

    let exec_device = match proj.executable_device {
        Some(ed) => u64::try_from(ed).map_err(|_| StoreError::IntegrityCheckFailed)?,
        None => return Ok(false),
    };

    if exec_device != proof.executable_device() {
        return Ok(false);
    }

    let exec_inode = match proj.executable_inode {
        Some(ei) => u64::try_from(ei).map_err(|_| StoreError::IntegrityCheckFailed)?,
        None => return Ok(false),
    };

    if exec_inode != proof.executable_inode() {
        return Ok(false);
    }

    let Some(cgrp_digest) = proj.cgroup_digest else {
        return Ok(false);
    };

    if cgrp_digest != proof.cgroup_digest().to_string() {
        return Ok(false);
    }

    let stop_utc = match (
        proj.stop_requested_at_utc,
        proj.stop_requested_at_seconds,
        proj.stop_requested_at_nanos,
    ) {
        (Some(utc), Some(secs), Some(nanos)) => {
            validate_canonical_timestamp(&utc, secs, nanos)?;
            utc
        }
        _ => return Ok(false),
    };

    let (Some(ended_utc), Some(ended_secs), Some(ended_nanos)) = (
        proj.ended_at_utc,
        proj.ended_at_seconds,
        proj.ended_at_nanos,
    ) else {
        return Ok(false);
    };

    if ended_utc != expected_proof_timestamp.wire
        || ended_secs != expected_proof_timestamp.seconds
        || ended_nanos != expected_proof_timestamp.nanos
    {
        return Ok(false);
    }

    let Some(exit_class_str) = proj.exit_class else {
        return Ok(false);
    };

    if exit_class_str != proof.exit_class().as_str() {
        return Ok(false);
    }

    let stored_exit_code = proj.exit_code;
    let expected_exit_code = proof.exit_code().map(i64::from);
    if stored_exit_code != expected_exit_code {
        return Ok(false);
    }

    if let Some(_binding) = proof.session_binding_digest() {
        if stop_utc.is_empty() {
            return Ok(false);
        }

        let (_started_utc, _started_secs, _started_nanos) =
            match (proj.started_utc, proj.started_seconds, proj.started_nanos) {
                (Some(utc), Some(secs), Some(nanos)) => {
                    validate_canonical_timestamp(&utc, secs, nanos)?;
                    (utc, secs, nanos)
                }
                _ => return Ok(false),
            };

        let (_hb_utc, _hb_secs, _hb_nanos) = match (
            proj.heartbeat_utc,
            proj.heartbeat_seconds,
            proj.heartbeat_nanos,
        ) {
            (Some(utc), Some(secs), Some(nanos)) => {
                validate_canonical_timestamp(&utc, secs, nanos)?;
                (utc, secs, nanos)
            }
            _ => return Ok(false),
        };

        let _hb_blob = match proj.heartbeat_monotonic_nanos_blob {
            Some(blob) => {
                if blob.len() != 16 {
                    return Ok(false);
                }
                load_parse::parse_u128(&blob).map_err(|_| StoreError::IntegrityCheckFailed)?
            }
            None => return Ok(false),
        };

        if let Some(hb_gen) = proj.heartbeat_service_generation {
            let expected_gen =
                u64::try_from(lease_gen).map_err(|_| StoreError::IntegrityCheckFailed)?;
            if u64::try_from(hb_gen).map_err(|_| StoreError::IntegrityCheckFailed)? != expected_gen
            {
                return Ok(false);
            }
        } else {
            return Ok(false);
        }
    } else {
        if proj.started_utc.is_some()
            || proj.started_seconds.is_some()
            || proj.started_nanos.is_some()
        {
            return Ok(false);
        }

        if proj.heartbeat_utc.is_some()
            || proj.heartbeat_seconds.is_some()
            || proj.heartbeat_nanos.is_some()
            || proj.heartbeat_monotonic_nanos_blob.is_some()
            || proj.heartbeat_service_generation.is_some()
        {
            return Ok(false);
        }
    }

    Ok(true)
}
