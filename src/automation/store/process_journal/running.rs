use rusqlite::{OptionalExtension, TransactionBehavior, named_params};

use crate::automation::{
    contracts::{AutomationOperation, FencingGeneration, LeaseId, LeaseStatus},
    lease::ClockSample,
    policy::EffectivePolicy,
};

use super::super::{
    StoreError,
    ids::{AUDIT_PREFIX, random_id},
    load, load_parse, ownership,
    process_journal_types::{HarnessHandshakeEvidence, RunningExecution, StartingExecution},
};

impl super::super::ReadyStore {
    pub(in crate::automation::store) fn record_running(
        &mut self,
        starting: &mut StartingExecution,
        control: &crate::automation::lease::LeaseControl<'_>,
        current_policy: &EffectivePolicy,
        handshake: &HarnessHandshakeEvidence,
        now: &ClockSample,
    ) -> Result<super::super::CommittedMutation<RunningExecution>, StoreError> {
        if !starting.is_available() {
            return Err(StoreError::InvalidTransition);
        }

        if starting.process_row_version() != 2 {
            return Err(StoreError::ConcurrentMutation);
        }

        if starting.service_generation() != self.core.service_generation {
            return Err(StoreError::ConcurrentMutation);
        }

        let mut audit_candidates = Vec::new();
        for _ in 0..super::super::ids::COLLISION_RETRIES {
            audit_candidates
                .push(random_id(AUDIT_PREFIX).map_err(|()| StoreError::EntropyUnavailable)?);
        }

        let lease_id_str = starting.lease().to_string();
        let lease_id_parsed: LeaseId = lease_id_str
            .as_str()
            .parse()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let session_id = starting.session().to_string();
        let process_id = starting.process().to_string();
        let execution_request_id = starting.execution_request().to_string();
        let committed_lease_row_version = starting.committed_lease_row_version();

        let first = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if !ownership::caller_matches(&first, &lease_id_parsed, control.caller_subject)? {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(super::super::CommittedMutation::authentication_denied(
                AutomationOperation::ExecutionStart,
            ));
        }

        let Some(loaded) = load::lease_by_id(&first, lease_id_str.as_str())? else {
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

        let lease_gen = i64::try_from(loaded.origin_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let boot_identity_check: Option<String> = first
            .query_row(
                "SELECT boot_identity FROM service_generations
                 WHERE service_generation = :service_generation AND start_outcome = 'READY'",
                named_params! { ":service_generation": lease_gen },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let boot_id_expected = self.core.boot_identity.canonical();
        if boot_identity_check.as_deref() != Some(boot_id_expected) {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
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

        let fencing_gen = control.fencing_generation.get();
        let fencing_gen_i64 =
            i64::try_from(fencing_gen).map_err(|_| StoreError::IntegrityCheckFailed)?;

        let session_row: Option<i64> = first
            .query_row(
                "SELECT row_version FROM lease_sessions
                 WHERE session_id = :session_id AND lease_id = :lease_id
                 AND service_generation = :service_generation AND state = 'OPEN'
                 AND session_binding_digest IS NULL AND reconnect_permitted = 0
                 AND observed_fencing_generation = :fencing_generation",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":service_generation": lease_gen,
                    ":fencing_generation": fencing_gen_i64,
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
                 AND state = 'STARTING'
                 AND row_version = 2
                 AND session_action = 'CREATE'
                 AND recovery_disposition = 'NONE'
                 AND observed_fencing_generation = :fencing_generation
                 AND process_id_number IS NOT NULL
                 AND process_boot_identity IS NOT NULL
                 AND process_start_ticks IS NOT NULL
                 AND executable_digest IS NOT NULL
                 AND executable_device IS NOT NULL
                 AND executable_inode IS NOT NULL
                 AND cgroup_digest IS NOT NULL
                 AND worker_identity IS NOT NULL
                 AND started_at_utc IS NULL
                 AND started_at_seconds IS NULL
                 AND started_at_nanos IS NULL
                 AND stop_requested_at_utc IS NULL
                 AND stop_requested_at_seconds IS NULL
                 AND stop_requested_at_nanos IS NULL
                 AND ended_at_utc IS NULL
                 AND ended_at_seconds IS NULL
                 AND ended_at_nanos IS NULL
                 AND exit_code IS NULL
                 AND heartbeat_at_utc IS NULL
                 AND heartbeat_at_seconds IS NULL
                 AND heartbeat_at_nanos IS NULL
                 AND heartbeat_monotonic_nanos IS NULL
                 AND heartbeat_service_generation IS NULL
                 AND exit_class IS NULL",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":service_generation": lease_gen,
                    ":fencing_generation": fencing_gen_i64,
                },
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?)),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some((
            proc_lease,
            proc_session,
            proc_request,
            _proc_row,
            _proc_state,
            _proc_session_action,
            _proc_recovery_disposition,
        )) = process_check
        else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

        if proc_lease != lease_id_str
            || proc_session != session_id
            || proc_request != execution_request_id
        {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        first
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if self.core.has_cleanup_deferred() {
            return Err(StoreError::RecoveryRequired);
        }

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

        if !ownership::caller_matches(&second, &lease_id_parsed, control.caller_subject)? {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(super::super::CommittedMutation::authentication_denied(
                AutomationOperation::ExecutionStart,
            ));
        }

        let Some(mut loaded) = load::lease_by_id(&second, lease_id_str.as_str())? else {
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

        let boot_identity_check: Option<String> = second
            .query_row(
                "SELECT boot_identity FROM service_generations
                 WHERE service_generation = :service_generation AND start_outcome = 'READY'",
                named_params! { ":service_generation": lease_gen },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let boot_id_expected = self.core.boot_identity.canonical();
        if boot_identity_check.as_deref() != Some(boot_id_expected) {
            second
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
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

        let session_row_before_update: Option<i64> = second
            .query_row(
                "SELECT row_version FROM lease_sessions
                 WHERE session_id = :session_id AND lease_id = :lease_id
                 AND service_generation = :service_generation AND state = 'OPEN'
                 AND session_binding_digest IS NULL AND reconnect_permitted = 0
                 AND observed_fencing_generation = :fencing_generation",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":service_generation": lease_gen,
                    ":fencing_generation": fencing_gen_i64,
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

        let profile_uid = loaded.snapshot.profile_uid().clone();
        let prior_status = loaded.lease.status();
        let authorize_result = loaded.lease.authorize_launch(control, current_policy, now);

        if let Err(domain_err) = authorize_result {
            let after_status = loaded.lease.status();
            let after_snapshot = loaded.lease.snapshot();
            let became_term = !super::super::lifecycle_types::terminal_status(prior_status)
                && super::super::lifecycle_types::terminal_status(after_status);

            let persisted_row_version = super::super::lifecycle::persist::persist(
                &second,
                &loaded,
                &after_snapshot,
                now.wall(),
                super::super::lifecycle::persist::AuditActor::Service,
                self.core.service_generation,
            )?;

            if became_term {
                super::super::capacity::release_if_resolved(
                    &second,
                    loaded.snapshot.lease_id(),
                    now.wall(),
                )?;
            }

            let identity_response = loaded
                .lease
                .identity_response()
                .map_err(|_| StoreError::IntegrityCheckFailed)?;

            second.commit().map_err(|_| {
                starting.mark_commit_attempted();
                self.core.durability_uncertain = true;
                self.core.latch_profile_cleanup(profile_uid.clone());
                StoreError::DatabaseUnavailable
            })?;

            let mut committed = super::super::CommittedMutation::new(
                AutomationOperation::ExecutionStart,
                identity_response,
                persisted_row_version,
                Err(domain_err),
            );

            if became_term
                && let Err(error) = self
                    .core
                    .post_terminal_cleanup(loaded.snapshot.lease_id(), &profile_uid)
            {
                self.core.latch_cleanup_failure(profile_uid, error);
                committed.mark_cleanup_deferred();
            }

            starting.update_committed_lease_row_version(persisted_row_version)?;

            return Ok(committed);
        }

        let heartbeat_wall = super::super::records::StoredTimestamp::from_utc(now.wall())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let heartbeat_monotonic_bytes = now.monotonic().as_nanoseconds().to_be_bytes().to_vec();

        let current_gen = i64::try_from(self.core.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let session_update_rows = second
            .execute(
                "UPDATE lease_sessions SET
                    state = 'OPEN',
                    session_binding_digest = :session_binding_digest,
                    reconnect_permitted = 0,
                    observed_fencing_generation = :fencing_generation,
                    row_version = 2
                 WHERE session_id = :session_id
                   AND lease_id = :lease_id
                   AND service_generation = :service_generation
                   AND state = 'OPEN'
                   AND session_binding_digest IS NULL
                   AND reconnect_permitted = 0
                   AND row_version = 1",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":service_generation": lease_gen,
                    ":session_binding_digest": handshake.session_binding_digest().to_string(),
                    ":fencing_generation": fencing_gen_i64,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if session_update_rows != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let session_revision_inserted = second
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
                   AND ls.row_version = 2",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":service_generation": lease_gen,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if session_revision_inserted != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let process_update_rows = second
            .execute(
                "UPDATE lease_processes SET
                    state = 'RUNNING',
                    started_at_utc = :started_at_utc,
                    started_at_seconds = :started_at_seconds,
                    started_at_nanos = :started_at_nanos,
                    heartbeat_at_utc = :heartbeat_at_utc,
                    heartbeat_at_seconds = :heartbeat_at_seconds,
                    heartbeat_at_nanos = :heartbeat_at_nanos,
                    heartbeat_monotonic_nanos = :heartbeat_monotonic_nanos,
                    heartbeat_service_generation = :heartbeat_service_generation,
                    observed_fencing_generation = :observed_fencing_generation,
                    row_version = 3
                 WHERE process_id = :process_id
                   AND lease_id = :lease_id
                   AND session_id = :session_id
                   AND execution_request_id = :execution_request_id
                   AND record_format_version = 2
                   AND state = 'STARTING'
                   AND row_version = 2
                   AND service_generation = :service_generation
                   AND session_action = 'CREATE'
                   AND recovery_disposition = 'NONE'
                   AND observed_fencing_generation = :fencing_check
                   AND process_id_number IS NOT NULL
                   AND process_boot_identity IS NOT NULL
                   AND process_start_ticks IS NOT NULL
                   AND executable_digest IS NOT NULL
                   AND executable_device IS NOT NULL
                   AND executable_inode IS NOT NULL
                   AND cgroup_digest IS NOT NULL
                   AND worker_identity IS NOT NULL
                   AND started_at_utc IS NULL
                   AND started_at_seconds IS NULL
                   AND started_at_nanos IS NULL
                   AND stop_requested_at_utc IS NULL
                   AND stop_requested_at_seconds IS NULL
                   AND stop_requested_at_nanos IS NULL
                   AND ended_at_utc IS NULL
                   AND ended_at_seconds IS NULL
                   AND ended_at_nanos IS NULL
                   AND exit_code IS NULL
                   AND heartbeat_at_utc IS NULL
                   AND heartbeat_at_seconds IS NULL
                   AND heartbeat_at_nanos IS NULL
                   AND heartbeat_monotonic_nanos IS NULL
                   AND heartbeat_service_generation IS NULL
                   AND exit_class IS NULL",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                    ":service_generation": lease_gen,
                    ":fencing_check": fencing_gen_i64,
                    ":started_at_utc": heartbeat_wall.wire,
                    ":started_at_seconds": heartbeat_wall.seconds,
                    ":started_at_nanos": heartbeat_wall.nanos,
                    ":heartbeat_at_utc": heartbeat_wall.wire,
                    ":heartbeat_at_seconds": heartbeat_wall.seconds,
                    ":heartbeat_at_nanos": heartbeat_wall.nanos,
                    ":heartbeat_monotonic_nanos": heartbeat_monotonic_bytes.as_slice(),
                    ":heartbeat_service_generation": current_gen,
                    ":observed_fencing_generation": fencing_gen_i64,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if process_update_rows != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let event_at = now.wall();
        let now_ts = super::super::records::StoredTimestamp::from_utc(event_at)
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let after_snapshot = loaded.lease.snapshot();
        let audit_sequence = loaded.next_audit_sequence;

        let next_sequence = loaded
            .next_audit_sequence
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        let base_row_version = super::super::lifecycle::persist::persist(
            &second,
            &loaded,
            &after_snapshot,
            event_at,
            super::super::lifecycle::persist::AuditActor::Service,
            self.core.service_generation,
        )?;

        let new_row_version = base_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;

        let mut audit_id = None;
        for candidate in &audit_candidates {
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
                    lp.started_at_utc, lp.started_at_seconds, lp.started_at_nanos,
                    NULL, NULL, NULL,
                    NULL, NULL, NULL, lp.exit_code,
                    lp.record_format_version, lp.execution_request_id, lp.execution_request_digest,
                    lp.session_id, 2, lp.session_action, lp.row_version,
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
                   AND lp.row_version = 3
                   AND lp.state = 'RUNNING'",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                    ":service_generation": lease_gen,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if rows_inserted != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let session_details_inserted = second
            .execute(
                "INSERT INTO process_event_details (
                    audit_event_id, lease_id, process_id, record_format_version,
                    session_id, execution_request_id, process_row_version,
                    session_row_version, exit_class
                 ) VALUES (
                    :audit_event_id, :lease_id, :process_id, 2,
                    :session_id, :execution_request_id, 3, 2, NULL)",
                named_params! {
                    ":audit_event_id": audit_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":process_id": process_id.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if session_details_inserted != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let lease_update_rows = second
            .execute(
                "UPDATE leases SET
                    row_version = :new_row_version,
                    next_audit_sequence = :next_sequence
                 WHERE lease_id = :lease_id
                   AND row_version = :expected_row_version
                   AND next_audit_sequence = :expected_sequence",
                named_params! {
                    ":new_row_version": i64::try_from(new_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":next_sequence": i64::try_from(next_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":lease_id": lease_id_str.as_str(),
                    ":expected_row_version": i64::try_from(base_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":expected_sequence": i64::try_from(loaded.next_audit_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if lease_update_rows != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let audit_inserted = second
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
                    'process.started', 'succeeded', 'ACTIVE', l.recovery_state, l.quarantined,
                    :event_at_utc, :event_at_seconds, :event_at_nanos, 'service',
                    r.client_request_id, l.tenant_id, l.work_order_id,
                    l.work_order_digest, l.run_id, l.attempt_id, l.role, l.provider,
                    l.profile_uid, l.profile_ref, l.repository_id, l.workspace_id,
                    l.environment, l.authenticated_caller, l.host_identity,
                    :fencing_generation, :policy_digest, NULL, NULL
                 FROM leases l JOIN lease_requests r ON r.request_record_id = l.request_record_id
                 WHERE l.lease_id = :lease_id",
                named_params! {
                    ":audit_id": audit_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":sequence": i64::try_from(audit_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":service_generation": current_gen,
                    ":event_at_utc": now_ts.wire,
                    ":event_at_seconds": now_ts.seconds,
                    ":event_at_nanos": now_ts.nanos,
                    ":fencing_generation": fencing_gen_i64,
                    ":policy_digest": current_policy.digest().to_string(),
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if audit_inserted != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        load::validate_all_leases(&second)?;

        starting.mark_commit_attempted();

        second.commit().map_err(|_| {
            self.core.durability_uncertain = true;
            self.core.latch_profile_cleanup(profile_uid);
            StoreError::DatabaseUnavailable
        })?;

        let running = RunningExecution::new(
            lease_id_str,
            session_id,
            process_id,
            execution_request_id,
            new_row_version,
            2,
            3,
            FencingGeneration::from_value(fencing_gen)
                .map_err(|_| StoreError::IntegrityCheckFailed)?,
            self.core.service_generation,
        )?;

        let response = loaded
            .lease
            .identity_response()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        Ok(super::super::CommittedMutation::new(
            AutomationOperation::ExecutionStart,
            response,
            new_row_version,
            Ok(running),
        ))
    }
}
