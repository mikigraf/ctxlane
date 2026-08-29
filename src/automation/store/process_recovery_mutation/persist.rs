use rusqlite::{Transaction, named_params};

use crate::automation::{contracts::Sha256Digest, lease::ServiceClockGeneration};

use super::super::{
    StoreError,
    ids::{RECOVERY_PREFIX, allocate_id},
    lifecycle::persist::AuditCandidates,
    process_journal_types::recovery::RecoveryInspectionProof,
    records::StoredTimestamp,
};
use super::Outcome;

/// Clear the recovery latch while preserving the lease row version.  The
/// caller immediately performs the exact terminal CAS (or the process-exit
/// audit) in the same transaction; no externally visible ready state can
/// observe this intermediate row.
pub(super) fn clear_recovery_flags(
    transaction: &Transaction<'_>,
    lease_id: &str,
    expected_row_version: u64,
) -> Result<(), StoreError> {
    let changed = transaction
        .execute(
            "UPDATE leases SET recovery_state = 'NONE', quarantined = 0
             WHERE lease_id = :lease_id AND row_version = :row_version
               AND recovery_state IN ('NONE', 'REQUIRED')
               AND quarantined IN (0, 1)",
            named_params! {
                ":lease_id": lease_id,
                ":row_version": i64::try_from(expected_row_version)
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
pub(super) fn insert_recovery_proof(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    outcome: Outcome,
    digest: &Sha256Digest,
    observed_ts: &StoredTimestamp<'_>,
    committed_lease_row_version: u64,
    committed_session_row_version: u64,
    committed_process_row_version: u64,
) -> Result<(), StoreError> {
    let recovery_proof_id = allocate_id(
        transaction,
        RECOVERY_PREFIX,
        "SELECT EXISTS(SELECT 1 FROM process_recovery_proofs WHERE recovery_proof_id = ?1)",
    )?;
    let birth = proof.process_birth_evidence();
    let monotonic: [u8; 16] = proof.monotonic_nanos().to_be_bytes();
    let inserted = transaction
        .execute(
            "INSERT INTO process_recovery_proofs (
                recovery_proof_id, ticket_binding_digest, lease_id, session_id, process_id,
                execution_request_id, phase, kind, origin_service_generation,
                resolver_service_generation, resolver_boot_identity,
                predecessor_lease_row_version, committed_lease_row_version,
                predecessor_session_row_version, committed_session_row_version,
                predecessor_process_row_version, committed_process_row_version,
                observed_fencing_generation, observed_at_utc, observed_at_seconds, observed_at_nanos,
                observed_monotonic_nanos, process_id_number, process_boot_identity, process_start_ticks,
                executable_digest, executable_device, executable_inode, cgroup_digest,
                session_binding_digest, exit_code
             ) VALUES (
                :recovery_proof_id, :ticket_binding_digest, :lease_id, :session_id, :process_id,
                :execution_request_id, :phase, :kind, :origin_generation,
                :resolver_generation, :resolver_boot_identity,
                :predecessor_lease_row_version, :committed_lease_row_version,
                :predecessor_session_row_version, :committed_session_row_version,
                :predecessor_process_row_version, :committed_process_row_version,
                :observed_fencing_generation, :observed_at_utc, :observed_at_seconds, :observed_at_nanos,
                :observed_monotonic_nanos, :process_id_number, :process_boot_identity, :process_start_ticks,
                :executable_digest, :executable_device, :executable_inode, :cgroup_digest,
                :session_binding_digest, :exit_code
             )",
            named_params! {
                ":recovery_proof_id": recovery_proof_id,
                ":ticket_binding_digest": digest.to_string(),
                ":lease_id": proof.lease_id(),
                ":session_id": proof.session_id(),
                ":process_id": proof.process_id(),
                ":execution_request_id": proof.execution_request_id(),
                ":phase": outcome.phase(),
                ":kind": outcome.kind(),
                ":origin_generation": i64::try_from(proof.origin_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":resolver_generation": i64::try_from(proof.resolver_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":resolver_boot_identity": proof.resolver_boot_identity(),
                ":predecessor_lease_row_version": i64::try_from(proof.predecessor_lease_version())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":committed_lease_row_version": i64::try_from(committed_lease_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":predecessor_session_row_version": i64::try_from(proof.predecessor_session_version())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":committed_session_row_version": i64::try_from(committed_session_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":predecessor_process_row_version": i64::try_from(proof.predecessor_process_version())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":committed_process_row_version": i64::try_from(committed_process_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":observed_fencing_generation": i64::try_from(proof.observed_fencing_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":observed_at_utc": observed_ts.wire,
                ":observed_at_seconds": observed_ts.seconds,
                ":observed_at_nanos": observed_ts.nanos,
                ":observed_monotonic_nanos": monotonic.as_slice(),
                ":process_id_number": i64::try_from(birth.pid())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":process_boot_identity": birth.boot_identity(),
                ":process_start_ticks": i64::try_from(birth.start_ticks())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":executable_digest": birth.executable_digest().to_string(),
                ":executable_device": i64::try_from(birth.executable_device())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":executable_inode": i64::try_from(birth.executable_inode())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":cgroup_digest": birth.cgroup_digest().to_string(),
                ":session_binding_digest": proof.session_binding_digest().map(|digest| digest.to_string()),
                ":exit_code": proof.exit_code().map(i64::from),
            },
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

pub(super) fn update_session(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    outcome: Outcome,
    observed_ts: &StoredTimestamp<'_>,
    committed_session_row_version: u64,
) -> Result<(), StoreError> {
    let predecessor_row = i64::try_from(proof.predecessor_session_version())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_row = i64::try_from(committed_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let predecessor_state_clause = match outcome {
        Outcome::Live => unreachable!("live recovery uses update_session_live"),
        Outcome::Absent => "state IN ('QUARANTINED', 'RECOVERY_REQUIRED')",
        Outcome::Terminated => "state = 'CLOSING'",
    };
    let updated = transaction
        .execute(
            &format!(
                "UPDATE lease_sessions SET
                    state = 'CLOSED',
                    reconnect_permitted = 0,
                    closed_at_utc = :closed_at_utc, closed_at_seconds = :closed_at_seconds,
                    closed_at_nanos = :closed_at_nanos, closed_disposition = 'RECOVERY',
                    row_version = :new_row_version
                 WHERE session_id = :session_id AND lease_id = :lease_id
                   AND service_generation = :service_generation
                   AND row_version = :old_row_version
                   AND closed_at_utc IS NULL AND closed_at_seconds IS NULL
                   AND closed_at_nanos IS NULL AND closed_disposition IS NULL
                   AND {predecessor_state_clause}"
            ),
            named_params! {
                ":session_id": proof.session_id(),
                ":lease_id": proof.lease_id(),
                ":service_generation": i64::try_from(proof.origin_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":old_row_version": predecessor_row,
                ":new_row_version": new_row,
                ":closed_at_utc": observed_ts.wire,
                ":closed_at_seconds": observed_ts.seconds,
                ":closed_at_nanos": observed_ts.nanos,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if updated == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

pub(super) fn update_session_live(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    committed_session_row_version: u64,
) -> Result<(), StoreError> {
    let predecessor_row = i64::try_from(proof.predecessor_session_version())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_row = i64::try_from(committed_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let updated = transaction
        .execute(
            "UPDATE lease_sessions SET
                state = 'CLOSING', reconnect_permitted = 0,
                row_version = :new_row_version
             WHERE session_id = :session_id AND lease_id = :lease_id
               AND service_generation = :service_generation
               AND row_version = :old_row_version
               AND state IN ('QUARANTINED', 'RECOVERY_REQUIRED')",
            named_params! {
                ":session_id": proof.session_id(),
                ":lease_id": proof.lease_id(),
                ":service_generation": i64::try_from(proof.origin_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":old_row_version": predecessor_row,
                ":new_row_version": new_row,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if updated == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

pub(super) fn insert_session_revision(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    committed_session_row_version: u64,
    expected_state: &str,
) -> Result<(), StoreError> {
    let new_row = i64::try_from(committed_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let inserted = transaction
        .execute(
            "INSERT INTO lease_session_revisions (
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             ) SELECT
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             FROM lease_sessions
             WHERE session_id = :session_id AND lease_id = :lease_id
               AND service_generation = :service_generation
               AND state = :expected_state AND row_version = :row_version",
            named_params! {
                ":session_id": proof.session_id(),
                ":lease_id": proof.lease_id(),
                ":service_generation": i64::try_from(proof.origin_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":expected_state": expected_state,
                ":row_version": new_row,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

pub(super) fn update_process(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    outcome: Outcome,
    observed_ts: &StoredTimestamp<'_>,
    committed_process_row_version: u64,
) -> Result<(), StoreError> {
    let predecessor_row = i64::try_from(proof.predecessor_process_version())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_row = i64::try_from(committed_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let exit_code = proof.exit_code().map(i64::from);
    let predecessor_state_clause = match outcome {
        Outcome::Live => unreachable!("live recovery uses update_process_live"),
        Outcome::Absent => {
            "state IN ('QUARANTINED', 'RECOVERY_REQUIRED') AND recovery_disposition IN ('NONE', 'UNVERIFIABLE')"
        }
        Outcome::Terminated => "state = 'STOPPING' AND recovery_disposition = 'VERIFIED_LIVE'",
    };
    let updated = transaction
        .execute(
            &format!(
                "UPDATE lease_processes SET
                    state = 'EXITED',
                    recovery_disposition = :recovery_disposition,
                    exit_class = :exit_class,
                    exit_code = :exit_code,
                    ended_at_utc = :ended_at_utc, ended_at_seconds = :ended_at_seconds,
                    ended_at_nanos = :ended_at_nanos,
                    row_version = :new_row_version
                 WHERE process_id = :process_id AND lease_id = :lease_id
                   AND session_id = :session_id
                   AND execution_request_id = :execution_request_id
                   AND service_generation = :service_generation
                   AND process_id_number = :process_id_number
                   AND process_boot_identity = :process_boot_identity
                   AND process_start_ticks = :process_start_ticks
                   AND executable_digest = :executable_digest
                   AND executable_device = :executable_device
                   AND executable_inode = :executable_inode
                   AND cgroup_digest = :cgroup_digest
                   AND row_version = :old_row_version
                   AND ended_at_utc IS NULL AND ended_at_seconds IS NULL
                   AND ended_at_nanos IS NULL AND exit_class IS NULL AND exit_code IS NULL
                   AND {predecessor_state_clause}"
            ),
            named_params! {
                ":process_id": proof.process_id(),
                ":lease_id": proof.lease_id(),
                ":session_id": proof.session_id(),
                ":execution_request_id": proof.execution_request_id(),
                ":service_generation": i64::try_from(proof.origin_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":process_id_number": i64::try_from(proof.process_birth_evidence().pid())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":process_boot_identity": proof.process_birth_evidence().boot_identity(),
                ":process_start_ticks": i64::try_from(proof.process_birth_evidence().start_ticks())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":executable_digest": proof.process_birth_evidence().executable_digest().to_string(),
                ":executable_device": i64::try_from(proof.process_birth_evidence().executable_device())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":executable_inode": i64::try_from(proof.process_birth_evidence().executable_inode())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":cgroup_digest": proof.process_birth_evidence().cgroup_digest().to_string(),
                ":old_row_version": predecessor_row,
                ":new_row_version": new_row,
                ":recovery_disposition": outcome.recovery_disposition(),
                ":exit_class": outcome.exit_class(),
                ":exit_code": exit_code,
                ":ended_at_utc": observed_ts.wire,
                ":ended_at_seconds": observed_ts.seconds,
                ":ended_at_nanos": observed_ts.nanos,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if updated == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

pub(super) fn update_process_live(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    observed_ts: &StoredTimestamp<'_>,
    committed_process_row_version: u64,
) -> Result<(), StoreError> {
    let predecessor_row = i64::try_from(proof.predecessor_process_version())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_row = i64::try_from(committed_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let updated = transaction
        .execute(
            "UPDATE lease_processes SET
                state = 'STOPPING', recovery_disposition = 'VERIFIED_LIVE',
                stop_requested_at_utc = COALESCE(stop_requested_at_utc, :stop_requested_at_utc),
                stop_requested_at_seconds = COALESCE(stop_requested_at_seconds, :stop_requested_at_seconds),
                stop_requested_at_nanos = COALESCE(stop_requested_at_nanos, :stop_requested_at_nanos),
                row_version = :new_row_version
             WHERE process_id = :process_id AND lease_id = :lease_id
               AND session_id = :session_id AND execution_request_id = :execution_request_id
               AND service_generation = :service_generation
               AND process_id_number = :process_id_number
               AND process_boot_identity = :process_boot_identity
               AND process_start_ticks = :process_start_ticks
               AND executable_digest = :executable_digest
               AND executable_device = :executable_device
               AND executable_inode = :executable_inode
               AND cgroup_digest = :cgroup_digest
               AND row_version = :old_row_version
               AND ended_at_utc IS NULL AND ended_at_seconds IS NULL
               AND ended_at_nanos IS NULL AND exit_class IS NULL AND exit_code IS NULL
               AND (stop_requested_at_utc IS NULL OR stop_requested_at_utc = :stop_requested_at_utc)
               AND (stop_requested_at_seconds IS NULL OR stop_requested_at_seconds = :stop_requested_at_seconds)
               AND (stop_requested_at_nanos IS NULL OR stop_requested_at_nanos = :stop_requested_at_nanos)
               AND state IN ('QUARANTINED', 'RECOVERY_REQUIRED')
               AND recovery_disposition IN ('NONE', 'UNVERIFIABLE')",
            named_params! {
                ":process_id": proof.process_id(), ":lease_id": proof.lease_id(),
                ":session_id": proof.session_id(),
                ":execution_request_id": proof.execution_request_id(),
                ":service_generation": i64::try_from(proof.origin_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":process_id_number": i64::try_from(proof.process_birth_evidence().pid())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":process_boot_identity": proof.process_birth_evidence().boot_identity(),
                ":process_start_ticks": i64::try_from(proof.process_birth_evidence().start_ticks())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":executable_digest": proof.process_birth_evidence().executable_digest().to_string(),
                ":executable_device": i64::try_from(proof.process_birth_evidence().executable_device())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":executable_inode": i64::try_from(proof.process_birth_evidence().executable_inode())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":cgroup_digest": proof.process_birth_evidence().cgroup_digest().to_string(),
                ":old_row_version": predecessor_row, ":new_row_version": new_row,
                ":stop_requested_at_utc": observed_ts.wire,
                ":stop_requested_at_seconds": observed_ts.seconds,
                ":stop_requested_at_nanos": observed_ts.nanos,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if updated == 1 {
        Ok(())
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

pub(super) fn insert_process_revision(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    committed_session_row_version: u64,
    committed_process_row_version: u64,
    expected_state: &str,
) -> Result<(), StoreError> {
    let new_process_row = i64::try_from(committed_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let new_session_row = i64::try_from(committed_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let inserted = transaction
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
                lp.ended_at_utc, lp.ended_at_seconds, lp.ended_at_nanos, lp.exit_code,
                lp.record_format_version, lp.execution_request_id, lp.execution_request_digest,
                lp.session_id, :new_session_row_version, lp.session_action, lp.row_version,
                lp.harness_digest, lp.config_digest, lp.protocol_digest, lp.protocol_version,
                lp.process_boot_identity, lp.process_start_ticks, lp.executable_digest,
                lp.executable_device, lp.executable_inode, lp.cgroup_digest,
                lp.heartbeat_at_utc, lp.heartbeat_at_seconds, lp.heartbeat_at_nanos,
                lp.heartbeat_monotonic_nanos, lp.heartbeat_service_generation,
                lp.exit_class, lp.recovery_disposition
             FROM lease_processes lp
             WHERE lp.process_id = :process_id AND lp.lease_id = :lease_id
               AND lp.session_id = :session_id
               AND lp.execution_request_id = :execution_request_id
               AND lp.service_generation = :service_generation
               AND lp.state = :expected_state AND lp.row_version = :row_version",
            named_params! {
                ":process_id": proof.process_id(),
                ":lease_id": proof.lease_id(),
                ":session_id": proof.session_id(),
                ":execution_request_id": proof.execution_request_id(),
                ":service_generation": i64::try_from(proof.origin_service_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":expected_state": expected_state,
                ":new_session_row_version": new_session_row,
                ":row_version": new_process_row,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

pub(super) fn allocate_audit_id(
    transaction: &Transaction<'_>,
    candidates: &AuditCandidates,
) -> Result<String, StoreError> {
    for candidate in candidates.as_slice() {
        let exists: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM audit_events WHERE audit_event_id = ?1",
                [candidate.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if exists == 0 {
            return Ok(candidate.clone());
        }
    }
    Err(StoreError::IdentifierCollision)
}

pub(super) fn insert_process_event_detail(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    outcome: Outcome,
    audit_id: &str,
    committed_process_row_version: u64,
    committed_session_row_version: u64,
) -> Result<(), StoreError> {
    let inserted = transaction
        .execute(
            "INSERT INTO process_event_details (
                audit_event_id, lease_id, process_id, record_format_version,
                session_id, execution_request_id, process_row_version, session_row_version, exit_class
             ) VALUES (:audit_event_id, :lease_id, :process_id, 2, :session_id, :execution_request_id,
                        :process_row_version, :session_row_version, :exit_class)",
            named_params! {
                ":audit_event_id": audit_id,
                ":lease_id": proof.lease_id(),
                ":process_id": proof.process_id(),
                ":session_id": proof.session_id(),
                ":execution_request_id": proof.execution_request_id(),
                ":process_row_version": i64::try_from(committed_process_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":session_row_version": i64::try_from(committed_session_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":exit_class": outcome.exit_class(),
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

pub(super) fn insert_audit_event(
    transaction: &Transaction<'_>,
    proof: &RecoveryInspectionProof,
    audit_id: &str,
    outcome: Outcome,
    resolver_generation: ServiceClockGeneration,
    next_audit_sequence: u64,
    observed_ts: &StoredTimestamp<'_>,
) -> Result<(), StoreError> {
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
                :audit_id, l.lease_id, :sequence, :service_generation, :event_type,
                CASE WHEN :is_live = 1 THEN 'failed' ELSE 'succeeded' END,
                l.status, l.recovery_state, l.quarantined,
                :event_at_utc, :event_at_seconds, :event_at_nanos, 'service',
                r.client_request_id, l.tenant_id, l.work_order_id,
                l.work_order_digest, l.run_id, l.attempt_id, l.role, l.provider,
                l.profile_uid, l.profile_ref, l.repository_id, l.workspace_id,
                l.environment, l.authenticated_caller, l.host_identity,
                :fencing_generation, l.effective_policy_digest, l.refusal_code, l.reason_code
             FROM leases l JOIN lease_requests r ON r.request_record_id = l.request_record_id
             WHERE l.lease_id = :lease_id",
            named_params! {
                ":audit_id": audit_id,
                ":event_type": outcome.audit_event_type(),
                ":is_live": i64::from(outcome.is_live()),
                ":lease_id": proof.lease_id(),
                ":sequence": i64::try_from(next_audit_sequence)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":service_generation": i64::try_from(resolver_generation.get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ":event_at_utc": observed_ts.wire,
                ":event_at_seconds": observed_ts.seconds,
                ":event_at_nanos": observed_ts.nanos,
                ":fencing_generation": i64::try_from(proof.observed_fencing_generation().get())
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
            },
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}
