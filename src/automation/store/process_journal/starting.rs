use rusqlite::{OptionalExtension, TransactionBehavior, named_params};

use crate::automation::contracts::{LeaseId, LeaseStatus};

use super::super::{
    StoreError, load, load_parse,
    process_journal_types::{PreparedExecution, ProcessBirthEvidence, StartingExecution},
};

impl super::super::ReadyStore {
    pub(in crate::automation::store) fn ensure_exact_starting(
        &mut self,
        prepared: &mut PreparedExecution,
        evidence: &ProcessBirthEvidence,
    ) -> Result<StartingExecution, StoreError> {
        if let Some(starting) = self.read_back_exact_starting(prepared, evidence)? {
            return Ok(starting);
        }
        // The exact read proved this token still names row-1 LAUNCH_INTENT.
        // Re-enable only this sealed token and run the same CAS while allowing
        // the reconciliation to proceed despite the uncertainty it resolves.
        prepared.restore_for_exact_starting_reconciliation();
        self.record_starting_inner(prepared, evidence, true)
    }

    /// Resolve only the exact durable outcome of an uncertain STARTING commit.
    /// A row-1 launch intent is not promoted or aborted here; callers retain
    /// exact-child custody until reap is proven or the identical row-2 birth
    /// tuple is observed.
    pub(in crate::automation::store) fn read_back_exact_starting(
        &mut self,
        prepared: &PreparedExecution,
        evidence: &ProcessBirthEvidence,
    ) -> Result<Option<StartingExecution>, StoreError> {
        let generation = i64::try_from(self.core.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        let loaded = load::lease_by_id(&transaction, prepared.lease_id())?
            .ok_or(StoreError::ConcurrentMutation)?;
        if loaded.origin_generation != self.core.service_generation
            || loaded.lease.status() != LeaseStatus::Active
            || loaded.row_version != prepared.committed_lease_row_version()
            || loaded.quarantined
            || !matches!(loaded.recovery_state, load_parse::RecoveryState::None)
        {
            return Err(StoreError::ConcurrentMutation);
        }
        let boot: Option<String> = transaction
            .query_row(
                "SELECT boot_identity FROM service_generations
                  WHERE service_generation = :generation AND start_outcome = 'READY'",
                named_params! { ":generation": generation },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if boot.as_deref() != Some(self.core.boot_identity.canonical())
            || evidence.boot_identity() != self.core.boot_identity.canonical()
        {
            return Err(StoreError::InvalidBootIdentity);
        }
        let session_row: Option<i64> = transaction
            .query_row(
                "SELECT row_version FROM lease_sessions
                  WHERE session_id = :session_id AND lease_id = :lease_id
                    AND service_generation = :generation AND state = 'OPEN'",
                named_params! {
                    ":session_id": prepared.session_id(),
                    ":lease_id": prepared.lease_id(),
                    ":generation": generation,
                },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if session_row != Some(1) {
            return Err(StoreError::ConcurrentMutation);
        }
        let row = transaction
            .query_row(
                "SELECT state, row_version, process_id_number, process_boot_identity,
                        process_start_ticks, executable_digest, executable_device,
                        executable_inode, cgroup_digest, record_format_version,
                        session_action, recovery_disposition
                   FROM lease_processes
                  WHERE process_id = :process_id
                    AND lease_id = :lease_id
                    AND session_id = :session_id
                    AND execution_request_id = :execution_request_id
                    AND service_generation = :service_generation",
                named_params! {
                    ":process_id": prepared.process_id(),
                    ":lease_id": prepared.lease_id(),
                    ":session_id": prepared.session_id(),
                    ":execution_request_id": prepared.execution_request_id(),
                    ":service_generation": generation,
                },
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, String>(11)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let Some((
            state,
            row_version,
            pid,
            process_boot,
            ticks,
            digest,
            device,
            inode,
            cgroup,
            format,
            action,
            recovery,
        )) = row
        else {
            return Err(StoreError::ConcurrentMutation);
        };
        if format != 2 || action != "CREATE" || recovery != "NONE" {
            return Err(StoreError::ConcurrentMutation);
        }
        if state == "LAUNCH_INTENT"
            && row_version == 1
            && pid.is_none()
            && process_boot.is_none()
            && ticks.is_none()
            && digest.is_none()
            && device.is_none()
            && inode.is_none()
            && cgroup.is_none()
        {
            let revision_count: i64 = transaction
                .query_row(
                    "SELECT COUNT(*) FROM lease_process_revisions
                      WHERE process_id = :process_id AND lease_id = :lease_id
                        AND session_id = :session_id
                        AND execution_request_id = :execution_request_id
                        AND service_generation = :generation
                        AND state = 'LAUNCH_INTENT' AND row_version = 1
                        AND session_row_version = 1 AND record_format_version = 2
                        AND session_action = 'CREATE' AND recovery_disposition = 'NONE'
                        AND process_id_number IS NULL
                        AND process_boot_identity IS NULL
                        AND process_start_ticks IS NULL
                        AND executable_digest IS NULL
                        AND executable_device IS NULL
                        AND executable_inode IS NULL
                        AND cgroup_digest IS NULL",
                    named_params! {
                        ":process_id": prepared.process_id(),
                        ":lease_id": prepared.lease_id(),
                        ":session_id": prepared.session_id(),
                        ":execution_request_id": prepared.execution_request_id(),
                        ":generation": generation,
                    },
                    |row| row.get(0),
                )
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
            if revision_count != 1 {
                return Err(StoreError::IntegrityCheckFailed);
            }
            load::validate_all_leases(&transaction)?;
            transaction
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(None);
        }
        let expected_pid = i64::try_from(evidence.pid()).map_err(|_| StoreError::InvalidRequest)?;
        let expected_ticks =
            i64::try_from(evidence.start_ticks()).map_err(|_| StoreError::InvalidRequest)?;
        let expected_device =
            i64::try_from(evidence.executable_device()).map_err(|_| StoreError::InvalidRequest)?;
        let expected_inode =
            i64::try_from(evidence.executable_inode()).map_err(|_| StoreError::InvalidRequest)?;
        if state != "STARTING"
            || row_version != 2
            || pid != Some(expected_pid)
            || process_boot.as_deref() != Some(evidence.boot_identity())
            || ticks != Some(expected_ticks)
            || digest.as_deref() != Some(evidence.executable_digest().to_string().as_str())
            || device != Some(expected_device)
            || inode != Some(expected_inode)
            || cgroup.as_deref() != Some(evidence.cgroup_digest().to_string().as_str())
        {
            return Err(StoreError::ConcurrentMutation);
        }
        let revision_count: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM lease_process_revisions
                  WHERE process_id = :process_id AND lease_id = :lease_id
                    AND session_id = :session_id
                    AND execution_request_id = :execution_request_id
                    AND service_generation = :generation
                    AND state = 'STARTING' AND row_version = 2
                    AND session_row_version = 1 AND record_format_version = 2
                    AND session_action = 'CREATE' AND recovery_disposition = 'NONE'
                    AND process_id_number = :pid
                    AND process_boot_identity = :boot
                    AND process_start_ticks = :ticks
                    AND executable_digest = :digest
                    AND executable_device = :device
                    AND executable_inode = :inode
                    AND cgroup_digest = :cgroup",
                named_params! {
                    ":process_id": prepared.process_id(),
                    ":lease_id": prepared.lease_id(),
                    ":session_id": prepared.session_id(),
                    ":execution_request_id": prepared.execution_request_id(),
                    ":generation": generation,
                    ":pid": expected_pid,
                    ":boot": evidence.boot_identity(),
                    ":ticks": expected_ticks,
                    ":digest": evidence.executable_digest().to_string(),
                    ":device": expected_device,
                    ":inode": expected_inode,
                    ":cgroup": evidence.cgroup_digest().to_string(),
                },
                |row| row.get(0),
            )
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if revision_count != 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        load::validate_all_leases(&transaction)?;
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(Some(StartingExecution::new(
            prepared.lease_id().to_owned(),
            prepared.session_id().to_owned(),
            prepared.process_id().to_owned(),
            prepared.execution_request_id().to_owned(),
            prepared.committed_lease_row_version(),
            2,
            self.core.service_generation,
        )))
    }

    pub(in crate::automation::store) fn record_starting(
        &mut self,
        prepared: &mut PreparedExecution,
        evidence: &ProcessBirthEvidence,
    ) -> Result<StartingExecution, StoreError> {
        self.record_starting_inner(prepared, evidence, false)
    }

    fn record_starting_inner(
        &mut self,
        prepared: &mut PreparedExecution,
        evidence: &ProcessBirthEvidence,
        reconcile_uncertain_commit: bool,
    ) -> Result<StartingExecution, StoreError> {
        if !prepared.is_available() {
            return Err(StoreError::InvalidTransition);
        }

        if evidence.boot_identity() != self.core.boot_identity.canonical() {
            return Err(StoreError::InvalidBootIdentity);
        }

        let lease_id = prepared.lease_id().to_string();
        let session_id = prepared.session_id().to_string();
        let process_id = prepared.process_id().to_string();
        let execution_request_id = prepared.execution_request_id().to_string();
        let committed_lease_row_version = prepared.committed_lease_row_version();

        let first = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let Some(loaded) = load::lease_by_id(&first, lease_id.as_str())? else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

        if loaded.origin_generation != self.core.service_generation {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        if loaded.lease.status() != LeaseStatus::Active {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if !matches!(loaded.recovery_state, load_parse::RecoveryState::None) {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if loaded.quarantined {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if loaded.row_version != committed_lease_row_version {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let lease_gen = i64::try_from(loaded.origin_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let session_row: Option<i64> = first
            .query_row(
                "SELECT row_version FROM lease_sessions
                 WHERE session_id = :session_id AND lease_id = :lease_id
                 AND service_generation = :service_generation AND state = 'OPEN'",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":service_generation": lease_gen,
                },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        if session_row != Some(1) {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let process_check: Option<(String, String, String, i64, String, String, String)> = first
            .query_row(
                "SELECT lease_id, session_id, execution_request_id, row_version, state, session_action, recovery_disposition
                 FROM lease_processes
                 WHERE process_id = :process_id
                 AND record_format_version = 2
                 AND service_generation = :service_generation
                 AND process_id_number IS NULL
                 AND process_boot_identity IS NULL
                 AND process_start_ticks IS NULL
                 AND executable_digest IS NULL
                 AND executable_device IS NULL
                 AND executable_inode IS NULL
                 AND cgroup_digest IS NULL",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":service_generation": lease_gen,
                },
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?)),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some((
            proc_lease,
            proc_session,
            proc_request,
            proc_row,
            proc_state,
            proc_session_action,
            proc_recovery_disposition,
        )) = process_check
        else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

        if proc_lease != lease_id
            || proc_session != session_id
            || proc_request != execution_request_id
            || proc_row != 1
            || proc_state != "LAUNCH_INTENT"
            || proc_session_action != "CREATE"
            || proc_recovery_disposition != "NONE"
        {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if self.core.has_cleanup_deferred() && !reconcile_uncertain_commit {
            return Err(StoreError::RecoveryRequired);
        }

        let lease_id_parsed: LeaseId = lease_id
            .as_str()
            .parse()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        self.core
            .validate_lease_authority_guards(&lease_id_parsed, &loaded.snapshot)?;

        if self.core.has_cleanup_deferred() && !reconcile_uncertain_commit {
            return Err(StoreError::RecoveryRequired);
        }

        let second = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let Some(loaded) = load::lease_by_id(&second, lease_id.as_str())? else {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

        if loaded.origin_generation != self.core.service_generation {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        if loaded.lease.status() != LeaseStatus::Active {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if !matches!(loaded.recovery_state, load_parse::RecoveryState::None) {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if loaded.quarantined {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidTransition);
        }

        if loaded.row_version != committed_lease_row_version {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let boot_identity_str = evidence.boot_identity();
        let pid = i64::try_from(evidence.pid()).map_err(|_| StoreError::InvalidRequest)?;
        let start_ticks =
            i64::try_from(evidence.start_ticks()).map_err(|_| StoreError::InvalidRequest)?;
        let exec_device =
            i64::try_from(evidence.executable_device()).map_err(|_| StoreError::InvalidRequest)?;
        let exec_inode =
            i64::try_from(evidence.executable_inode()).map_err(|_| StoreError::InvalidRequest)?;

        let current_gen = i64::try_from(self.core.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let boot_row: Option<String> = second
            .query_row(
                "SELECT boot_identity FROM service_generations
                 WHERE service_generation = :generation AND start_outcome = 'READY'",
                named_params! {
                    ":generation": current_gen,
                },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some(stored_boot) = boot_row else {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
        };

        if stored_boot != self.core.boot_identity.canonical()
            || boot_identity_str != self.core.boot_identity.canonical()
        {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
        }

        let session_row_before_update: Option<i64> = second
            .query_row(
                "SELECT row_version FROM lease_sessions
                 WHERE session_id = :session_id AND lease_id = :lease_id
                 AND service_generation = :service_generation AND state = 'OPEN'",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":service_generation": lease_gen,
                },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        if session_row_before_update != Some(1) {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let rows_updated = second
            .execute(
                "UPDATE lease_processes SET
                    state = 'STARTING',
                    process_id_number = :pid,
                    process_boot_identity = :boot_identity,
                    process_start_ticks = :start_ticks,
                    executable_digest = :executable_digest,
                    executable_device = :executable_device,
                    executable_inode = :executable_inode,
                    cgroup_digest = :cgroup_digest,
                    row_version = 2
                 WHERE process_id = :process_id
                   AND lease_id = :lease_id
                   AND session_id = :session_id
                   AND execution_request_id = :execution_request_id
                   AND record_format_version = 2
                   AND state = 'LAUNCH_INTENT'
                   AND row_version = 1
                   AND service_generation = :service_generation
                   AND session_action = 'CREATE'
                   AND recovery_disposition = 'NONE'
                   AND process_id_number IS NULL
                   AND process_boot_identity IS NULL
                   AND process_start_ticks IS NULL
                   AND executable_digest IS NULL
                   AND executable_device IS NULL
                   AND executable_inode IS NULL
                   AND cgroup_digest IS NULL",
                named_params! {
                    ":pid": pid,
                    ":boot_identity": boot_identity_str,
                    ":start_ticks": start_ticks,
                    ":executable_digest": evidence.executable_digest().to_string(),
                    ":executable_device": exec_device,
                    ":executable_inode": exec_inode,
                    ":cgroup_digest": evidence.cgroup_digest().to_string(),
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                    ":service_generation": lease_gen,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if rows_updated != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let profile_uid = loaded.snapshot.profile_uid().clone();

        let rows_inserted = second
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
                    NULL, NULL, NULL,
                    NULL, NULL, NULL,
                    NULL, NULL, NULL, lp.exit_code,
                    lp.record_format_version, lp.execution_request_id, lp.execution_request_digest,
                    lp.session_id, 1, lp.session_action, lp.row_version,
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
                   AND lp.row_version = 2
                   AND lp.state = 'STARTING'",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                    ":service_generation": lease_gen,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if rows_inserted != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        load::validate_all_leases(&second)?;

        prepared.mark_commit_attempted();

        second.commit().map_err(|_| {
            self.core.durability_uncertain = true;
            self.core.latch_profile_cleanup(profile_uid);
            StoreError::DatabaseUnavailable
        })?;

        Ok(StartingExecution::new(
            lease_id,
            session_id,
            process_id,
            execution_request_id,
            committed_lease_row_version,
            2,
            self.core.service_generation,
        ))
    }
}
