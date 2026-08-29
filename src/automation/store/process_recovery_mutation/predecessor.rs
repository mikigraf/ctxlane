use rusqlite::{OptionalExtension, Row, Transaction, params};

use super::super::StoreError;
use super::super::process_journal_types::recovery::RecoveryInspectionProof;
use super::Outcome;

struct PredecessorProcessRow {
    lease_id: String,
    session_id: String,
    execution_request_id: String,
    service_generation: i64,
    state: String,
    recovery_disposition: String,
    observed_fencing_generation: i64,
    process_id_number: Option<i64>,
    process_boot_identity: Option<String>,
    process_start_ticks: Option<i64>,
    executable_digest: Option<String>,
    executable_device: Option<i64>,
    executable_inode: Option<i64>,
    cgroup_digest: Option<String>,
}

impl PredecessorProcessRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            lease_id: row.get(0)?,
            session_id: row.get(1)?,
            execution_request_id: row.get(2)?,
            service_generation: row.get(3)?,
            state: row.get(4)?,
            recovery_disposition: row.get(5)?,
            observed_fencing_generation: row.get(6)?,
            process_id_number: row.get(7)?,
            process_boot_identity: row.get(8)?,
            process_start_ticks: row.get(9)?,
            executable_digest: row.get(10)?,
            executable_device: row.get(11)?,
            executable_inode: row.get(12)?,
            cgroup_digest: row.get(13)?,
        })
    }
}

/// Distinguishes a stale predecessor (the claimed row version no longer
/// exists — `ConcurrentMutation`) from a contradictory one (the row version
/// exists but its content disagrees with the proof — `IntegrityCheckFailed`).
/// Both are read-only: neither branch writes anything.
///
/// The legal predecessor state differs by outcome, matching the schema's own
/// `process_recovery_proofs_insert_validation` trigger exactly: `ABSENT`
/// resolves a process the resolver could not find any trace of, so its
/// predecessor is `QUARANTINED`/`RECOVERY_REQUIRED` with disposition
/// `NONE`/`UNVERIFIABLE` (nothing has verified it yet). `TERMINATED`
/// resolves a process an *earlier* `LIVE_STOPPING` proof already verified
/// live and asked to stop, so its predecessor is `STOPPING` with disposition
/// `VERIFIED_LIVE` — never `QUARANTINED`/`RECOVERY_REQUIRED`.
pub(super) fn validate_predecessor_process(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    outcome: Outcome,
) -> Result<(), StoreError> {
    let predecessor_row = i64::try_from(proof.predecessor_process_version())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let row = transaction
        .query_row(
            "SELECT lease_id, session_id, execution_request_id, service_generation, state,
                    recovery_disposition, observed_fencing_generation,
                    process_id_number, process_boot_identity, process_start_ticks,
                    executable_digest, executable_device, executable_inode, cgroup_digest
             FROM lease_processes
             WHERE process_id = ?1 AND row_version = ?2 AND record_format_version = 2",
            params![proof.process_id(), predecessor_row],
            PredecessorProcessRow::from_row,
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::ConcurrentMutation)?;

    let birth = proof.process_birth_evidence();
    let origin_generation = i64::try_from(proof.origin_service_generation().get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let fencing = i64::try_from(proof.observed_fencing_generation().get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let pid = i64::try_from(birth.pid()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let start_ticks =
        i64::try_from(birth.start_ticks()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let executable_device =
        i64::try_from(birth.executable_device()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let executable_inode =
        i64::try_from(birth.executable_inode()).map_err(|_| StoreError::IntegrityCheckFailed)?;

    let predecessor_state_ok = match outcome {
        Outcome::Live | Outcome::Absent => {
            matches!(row.state.as_str(), "QUARANTINED" | "RECOVERY_REQUIRED")
                && matches!(row.recovery_disposition.as_str(), "NONE" | "UNVERIFIABLE")
        }
        Outcome::Terminated => {
            row.state == "STOPPING" && row.recovery_disposition == "VERIFIED_LIVE"
        }
    };

    let matches = row.lease_id == proof.lease_id()
        && row.session_id == proof.session_id()
        && row.execution_request_id == proof.execution_request_id()
        && row.service_generation == origin_generation
        && predecessor_state_ok
        && row.observed_fencing_generation == fencing
        && row.process_id_number == Some(pid)
        && row.process_boot_identity.as_deref() == Some(birth.boot_identity())
        && row.process_start_ticks == Some(start_ticks)
        && row.executable_digest == Some(birth.executable_digest().to_string())
        && row.executable_device == Some(executable_device)
        && row.executable_inode == Some(executable_inode)
        && row.cgroup_digest == Some(birth.cgroup_digest().to_string());

    if matches {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

struct PredecessorSessionRow {
    lease_id: String,
    service_generation: i64,
    state: String,
    session_binding_digest: Option<String>,
}

/// Mirrors [`validate_predecessor_process`]'s outcome split: `ABSENT`'s
/// predecessor session is `QUARANTINED`/`RECOVERY_REQUIRED`; `TERMINATED`'s
/// is `CLOSING` (the session was already being torn down when the earlier
/// `LIVE_STOPPING` proof verified the process live and requested its stop).
pub(super) fn validate_predecessor_session(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    outcome: Outcome,
) -> Result<(), StoreError> {
    let predecessor_row = i64::try_from(proof.predecessor_session_version())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let row = transaction
        .query_row(
            "SELECT lease_id, service_generation, state, session_binding_digest
             FROM lease_sessions WHERE session_id = ?1 AND row_version = ?2",
            params![proof.session_id(), predecessor_row],
            |row| {
                Ok(PredecessorSessionRow {
                    lease_id: row.get(0)?,
                    service_generation: row.get(1)?,
                    state: row.get(2)?,
                    session_binding_digest: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::ConcurrentMutation)?;

    let origin_generation = i64::try_from(proof.origin_service_generation().get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let expected_binding = proof
        .session_binding_digest()
        .map(|digest| digest.to_string());
    let predecessor_state_ok = match outcome {
        Outcome::Live | Outcome::Absent => {
            matches!(row.state.as_str(), "QUARANTINED" | "RECOVERY_REQUIRED")
        }
        Outcome::Terminated => row.state == "CLOSING",
    };

    let matches = row.lease_id == proof.lease_id()
        && row.service_generation == origin_generation
        && predecessor_state_ok
        && row.session_binding_digest == expected_binding;

    if matches {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}
