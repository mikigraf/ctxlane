use rusqlite::{TransactionBehavior, named_params};

use crate::automation::contracts::{LeaseId, LeaseReasonCode};
use crate::automation::lease::PersistedLeaseState;

use super::super::{
    StoreError, lifecycle, load,
    process_journal_types::exit::{CommittedProcessExit, VerifiedProcessExit},
    records::StoredTimestamp,
};

#[path = "exit/validate.rs"]
mod validate;

#[path = "exit/replay/mod.rs"]
mod replay;

fn disposition_from_lease_state(state: &PersistedLeaseState) -> Result<&'static str, StoreError> {
    match state {
        PersistedLeaseState::Closed {
            reason: LeaseReasonCode::Completed,
            ..
        } => Ok("GRACEFUL"),
        PersistedLeaseState::Closed {
            reason: LeaseReasonCode::WorkerFailed,
            ..
        }
        | PersistedLeaseState::Revoked { .. }
        | PersistedLeaseState::Expired { .. } => Ok("LEASE_TERMINAL"),
        _ => Err(StoreError::IntegrityCheckFailed),
    }
}

impl super::super::ReadyStore {
    pub(in crate::automation::store) fn record_verified_exit(
        &mut self,
        stop: &mut super::super::process_journal_types::CommittedStop,
        proof: &VerifiedProcessExit,
    ) -> Result<CommittedProcessExit, StoreError> {
        let audit_candidates = lifecycle::persist::AuditCandidates::new()?;

        let lease_id_str = proof.lease_id();
        let session_id = proof.session_id();
        let process_id = proof.process_id();
        let execution_request_id = proof.execution_request_id();

        let lease_gen = i64::try_from(proof.service_generation().get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let replay_check = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let classification =
            replay::classify_replay(&replay_check, stop, proof, self.core.service_generation)?;

        replay_check
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        match classification {
            replay::ReplayClassification::Exact {
                persisted_lease_row_version,
                persisted_session_row_version,
                persisted_process_row_version,
                released_count,
            } => {
                let mut result = CommittedProcessExit::new_already_recorded(
                    persisted_lease_row_version,
                    persisted_session_row_version,
                    persisted_process_row_version,
                    released_count,
                );
                if self.core.has_cleanup_deferred() {
                    result.mark_cleanup_deferred();
                }
                return Ok(result);
            }
            replay::ReplayClassification::NotRecorded => {}
        }

        if !stop.is_available() {
            return Err(StoreError::RecoveryRequired);
        }

        let first = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let Some(loaded) = load::lease_by_id(&first, lease_id_str)? else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

        validate::validate_proof_and_lease(
            &first,
            &loaded,
            stop,
            proof,
            self.core.service_generation,
        )?;

        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if self.core.has_cleanup_deferred() {
            return Err(StoreError::RecoveryRequired);
        }

        let lease_id_parsed: LeaseId = lease_id_str
            .parse()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        self.core
            .validate_lease_authority_guards(&lease_id_parsed, &loaded.snapshot)?;

        if self.core.has_cleanup_deferred() {
            return Err(StoreError::RecoveryRequired);
        }

        let second = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let Some(loaded) = load::lease_by_id(&second, lease_id_str)? else {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

        validate::validate_proof_and_lease(
            &second,
            &loaded,
            stop,
            proof,
            self.core.service_generation,
        )?;

        let profile_uid = loaded.snapshot.profile_uid().clone();
        let proof_wall = proof.wall_timestamp();
        let proof_ts =
            StoredTimestamp::from_utc(&proof_wall).map_err(|_| StoreError::IntegrityCheckFailed)?;

        let new_session_row_version = proof
            .session_row_version()
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        let new_process_row_version = proof
            .process_row_version()
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        let exit_class = proof.exit_class();
        let closed_disposition = disposition_from_lease_state(loaded.snapshot.persisted_state())?;

        let session_update = second
            .execute(
                "UPDATE lease_sessions SET
                    state = 'CLOSED',
                    reconnect_permitted = 0,
                    closed_at_utc = :closed_at_utc,
                    closed_at_seconds = :closed_at_seconds,
                    closed_at_nanos = :closed_at_nanos,
                    closed_disposition = :closed_disposition,
                    row_version = :new_row_version
                 WHERE session_id = :session_id
                   AND lease_id = :lease_id
                   AND service_generation = :service_generation
                   AND state = 'CLOSING'
                   AND reconnect_permitted = 0
                   AND observed_fencing_generation = :fence
                   AND session_binding_digest IS NOT DISTINCT FROM :binding
                   AND row_version = :old_row_version
                   AND closed_at_utc IS NULL
                   AND closed_at_seconds IS NULL
                   AND closed_at_nanos IS NULL
                   AND closed_disposition IS NULL",
                named_params! {
                    ":session_id": session_id,
                    ":lease_id": lease_id_str,
                    ":service_generation": lease_gen,
                    ":fence": i64::try_from(proof.observed_fencing_generation().get())
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":binding": proof.session_binding_digest().map(|d| d.to_string()),
                    ":closed_at_utc": proof_ts.wire,
                    ":closed_at_seconds": proof_ts.seconds,
                    ":closed_at_nanos": proof_ts.nanos,
                    ":closed_disposition": closed_disposition,
                    ":old_row_version": i64::try_from(proof.session_row_version())
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":new_row_version": i64::try_from(new_session_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if session_update != 1 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let exit_code_i64 = proof.exit_code().map(i64::from);

        let process_start_ticks_i64 = i64::try_from(proof.process_start_ticks())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let executable_device_i64 = i64::try_from(proof.executable_device())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let executable_inode_i64 = i64::try_from(proof.executable_inode())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let hb_utc = match proof.heartbeat_at_utc() {
            Some(ts) => Some(
                StoredTimestamp::from_utc(&ts)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?
                    .wire
                    .to_owned(),
            ),
            None => None,
        };
        let hb_mono_blob = proof
            .heartbeat_monotonic_nanos()
            .map(|m| m.to_be_bytes().to_vec());

        let process_update = second
            .execute(
                "UPDATE lease_processes SET
                    state = 'EXITED',
                    ended_at_utc = :ended_at_utc,
                    ended_at_seconds = :ended_at_seconds,
                    ended_at_nanos = :ended_at_nanos,
                    exit_code = :exit_code,
                    exit_class = :exit_class,
                    recovery_disposition = 'NONE',
                    row_version = :new_row_version
                 WHERE process_id = :process_id
                   AND lease_id = :lease_id
                   AND session_id = :session_id
                   AND execution_request_id = :execution_request_id
                   AND service_generation = :service_generation
                   AND record_format_version = 2
                   AND state = 'STOPPING'
                   AND observed_fencing_generation = :fence
                   AND row_version = :old_row_version
                   AND recovery_disposition = 'NONE'
                   AND process_id_number = :pid
                   AND process_boot_identity = :boot_identity
                   AND process_start_ticks = :start_ticks
                   AND executable_digest = :exe_digest
                   AND executable_device = :exe_device
                   AND executable_inode = :exe_inode
                   AND cgroup_digest = :cgroup_digest
                   AND stop_requested_at_utc IS NOT NULL
                   AND stop_requested_at_seconds IS NOT NULL
                   AND stop_requested_at_nanos IS NOT NULL
                   AND ended_at_utc IS NULL
                   AND ended_at_seconds IS NULL
                   AND ended_at_nanos IS NULL
                   AND exit_code IS NULL
                   AND exit_class IS NULL
                   AND (
                     (:binding IS NULL
                       AND started_at_utc IS NULL
                       AND started_at_seconds IS NULL
                       AND started_at_nanos IS NULL
                       AND heartbeat_at_utc IS NULL
                       AND heartbeat_at_seconds IS NULL
                       AND heartbeat_at_nanos IS NULL
                       AND heartbeat_monotonic_nanos IS NULL
                       AND heartbeat_service_generation IS NULL)
                     OR
                     (:binding IS NOT NULL
                       AND started_at_utc IS NOT NULL
                       AND started_at_seconds IS NOT NULL
                       AND started_at_nanos IS NOT NULL
                       AND heartbeat_at_utc IS NOT DISTINCT FROM :hb_utc
                       AND heartbeat_at_seconds IS NOT DISTINCT FROM :hb_secs
                       AND heartbeat_at_nanos IS NOT DISTINCT FROM :hb_nanos
                       AND heartbeat_monotonic_nanos IS NOT DISTINCT FROM :hb_mono
                       AND heartbeat_service_generation IS NOT DISTINCT FROM :hb_gen)
                   )",
                named_params! {
                    ":process_id": process_id,
                    ":lease_id": lease_id_str,
                    ":session_id": session_id,
                    ":execution_request_id": execution_request_id,
                    ":service_generation": lease_gen,
                    ":fence": i64::try_from(proof.observed_fencing_generation().get())
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":binding": proof.session_binding_digest().map(|d| d.to_string()),
                    ":pid": i64::try_from(proof.process_pid())
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":boot_identity": proof.process_boot_identity(),
                    ":start_ticks": process_start_ticks_i64,
                    ":exe_digest": proof.executable_digest().to_string(),
                    ":exe_device": executable_device_i64,
                    ":exe_inode": executable_inode_i64,
                    ":cgroup_digest": proof.cgroup_digest().to_string(),
                    ":ended_at_utc": proof_ts.wire,
                    ":ended_at_seconds": proof_ts.seconds,
                    ":ended_at_nanos": proof_ts.nanos,
                    ":exit_code": exit_code_i64,
                    ":exit_class": exit_class.as_str(),
                    ":old_row_version": i64::try_from(proof.process_row_version())
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":new_row_version": i64::try_from(new_process_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":hb_utc": hb_utc,
                    ":hb_secs": proof.heartbeat_at_seconds(),
                    ":hb_nanos": proof.heartbeat_at_nanos(),
                    ":hb_mono": hb_mono_blob,
                    ":hb_gen": proof.heartbeat_service_generation(),
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if process_update != 1 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let session_revision = second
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
                    ls.closed_at_utc, ls.closed_at_seconds, ls.closed_at_nanos, ls.closed_disposition
                 FROM lease_sessions ls
                 WHERE ls.session_id = :session_id
                   AND ls.lease_id = :lease_id
                   AND ls.service_generation = :service_generation
                   AND ls.state = 'CLOSED'
                   AND ls.row_version = :expected_row_version",
                named_params! {
                    ":session_id": session_id,
                    ":lease_id": lease_id_str,
                    ":service_generation": lease_gen,
                    ":expected_row_version": i64::try_from(new_session_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if session_revision != 1 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let process_revision = second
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
                 WHERE lp.process_id = :process_id
                   AND lp.lease_id = :lease_id
                   AND lp.session_id = :session_id
                   AND lp.execution_request_id = :execution_request_id
                   AND lp.service_generation = :service_generation
                   AND lp.state = 'EXITED'
                   AND lp.row_version = :expected_row_version",
                named_params! {
                    ":process_id": process_id,
                    ":lease_id": lease_id_str,
                    ":session_id": session_id,
                    ":execution_request_id": execution_request_id,
                    ":service_generation": lease_gen,
                    ":new_session_row_version": i64::try_from(new_session_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":expected_row_version": i64::try_from(new_process_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if process_revision != 1 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let mut audit_id = None;
        for candidate in audit_candidates.as_slice() {
            let exists: i64 = second
                .query_row(
                    "SELECT COUNT(*) FROM audit_events WHERE audit_event_id = :id",
                    named_params! { ":id": candidate.as_str() },
                    |row| row.get(0),
                )
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
            if exists == 0 {
                audit_id = Some(candidate.clone());
                break;
            }
        }
        let audit_id = audit_id.ok_or(StoreError::IdentifierCollision)?;

        let process_event_detail = second
            .execute(
                "INSERT INTO process_event_details (
                    audit_event_id, lease_id, process_id, record_format_version,
                    session_id, execution_request_id, process_row_version,
                    session_row_version, exit_class
                 ) VALUES (
                    :audit_event_id, :lease_id, :process_id, 2,
                    :session_id, :execution_request_id, :process_row_version, :session_row_version, :exit_class)",
                named_params! {
                    ":audit_event_id": audit_id.as_str(),
                    ":lease_id": lease_id_str,
                    ":process_id": process_id,
                    ":session_id": session_id,
                    ":execution_request_id": execution_request_id,
                    ":process_row_version": i64::try_from(new_process_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":session_row_version": i64::try_from(new_session_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":exit_class": exit_class.as_str(),
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if process_event_detail != 1 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let new_lease_row_version = loaded
            .row_version
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        let next_sequence = loaded
            .next_audit_sequence
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        let lease_update = second
            .execute(
                "UPDATE leases SET
                    row_version = :new_row_version,
                    next_audit_sequence = :next_sequence
                 WHERE lease_id = :lease_id
                   AND row_version = :expected_row_version
                   AND next_audit_sequence = :expected_sequence",
                named_params! {
                    ":new_row_version": i64::try_from(new_lease_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":next_sequence": i64::try_from(next_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":lease_id": lease_id_str,
                    ":expected_row_version": i64::try_from(loaded.row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":expected_sequence": i64::try_from(loaded.next_audit_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if lease_update != 1 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let current_gen = i64::try_from(self.core.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let effective_policy_digest = match loaded.snapshot.persisted_state() {
            PersistedLeaseState::Closed { authority, .. }
            | PersistedLeaseState::Revoked { authority, .. }
            | PersistedLeaseState::Expired { authority, .. } => {
                authority.effective_policy_digest().to_string()
            }
            _ => return Err(StoreError::IntegrityCheckFailed),
        };

        let audit_insert = second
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
                    :audit_id, l.lease_id, :sequence, :service_generation,
                    'process.exited', :outcome, l.status, l.recovery_state, l.quarantined,
                    :event_at_utc, :event_at_seconds, :event_at_nanos, 'service',
                    r.client_request_id, l.tenant_id, l.work_order_id,
                    l.work_order_digest, l.run_id, l.attempt_id, l.role, l.provider,
                    l.profile_uid, l.profile_ref, l.repository_id, l.workspace_id,
                    l.environment, l.authenticated_caller, l.host_identity,
                    :fencing_generation, :policy_digest, l.refusal_code, l.reason_code
                 FROM leases l JOIN lease_requests r ON r.request_record_id = l.request_record_id
                 WHERE l.lease_id = :lease_id",
                named_params! {
                    ":audit_id": audit_id.as_str(),
                    ":lease_id": lease_id_str,
                    ":sequence": i64::try_from(loaded.next_audit_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":service_generation": current_gen,
                    ":outcome": exit_class.outcome(),
                    ":event_at_utc": proof_ts.wire,
                    ":event_at_seconds": proof_ts.seconds,
                    ":event_at_nanos": proof_ts.nanos,
                    ":fencing_generation": i64::try_from(proof.observed_fencing_generation().get())
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":policy_digest": effective_policy_digest,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if audit_insert != 1 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let released_count = super::super::capacity::release_if_resolved(
            &second,
            &lease_id_parsed,
            &proof.wall_timestamp(),
        )?;

        if released_count != 4 {
            second
                .rollback()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::IntegrityCheckFailed);
        }

        load::validate_all_leases(&second)?;

        stop.mark_commit_uncertain();

        second.commit().map_err(|_| {
            self.core.durability_uncertain = true;
            self.core.latch_profile_cleanup(profile_uid.clone());
            StoreError::DatabaseUnavailable
        })?;

        stop.mark_consumed();

        let mut result = CommittedProcessExit::new_recorded(
            new_lease_row_version,
            new_session_row_version,
            new_process_row_version,
            released_count,
        );

        if let Err(error) = self
            .core
            .post_terminal_cleanup(&lease_id_parsed, &profile_uid)
        {
            self.core.latch_cleanup_failure(profile_uid, error);
            result.mark_cleanup_deferred();
        }

        Ok(result)
    }
}
