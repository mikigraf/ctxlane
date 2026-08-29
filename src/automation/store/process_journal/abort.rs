//! Atomic rollback of a prepared launch that never reached `STARTING`.
//!
//! The fixed-harness adapter can fail after the launch intent is durable but
//! before process birth is recorded.  This writer closes that narrow window
//! with the same process revision, audit-detail, lease-CAS, and full-graph
//! validation used by the normal process journal.  It deliberately accepts
//! only the prepared row (`LAUNCH_INTENT`, row 1, no birth evidence).

use rusqlite::{OptionalExtension, TransactionBehavior, named_params};

use crate::automation::{
    contracts::{LeaseId, LeaseReasonCode, LeaseStatus},
    lease::{ClockSample, LeaseDomainError},
};

use super::super::{
    StoreError, load, load_parse, process_journal_types::PreparedExecution,
    records::StoredTimestamp,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::automation::store) enum LaunchAbortClass {
    NeverStarted,
    LaunchFailed,
}

impl LaunchAbortClass {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NeverStarted => "NEVER_STARTED",
            Self::LaunchFailed => "LAUNCH_FAILED",
        }
    }
}

impl super::super::ReadyStore {
    /// Resolve a prepared launch whose fixed process could not be retained or
    /// journaled. The lease, session, and process all become terminal in one
    /// transaction, capacity is released only after that graph is complete,
    /// and both the lease transition and canonical `process.exited` event are
    /// durable before the token is consumed. A consumed prepared token cannot
    /// be used to launch again, while a later admission retry observes the
    /// terminal journal row and returns `AlreadyJournaled`.
    pub(in crate::automation::store) fn record_launch_abort(
        &mut self,
        prepared: &mut PreparedExecution,
        now: &ClockSample,
        class: LaunchAbortClass,
    ) -> Result<(), StoreError> {
        if !prepared.is_available() {
            return Err(StoreError::InvalidTransition);
        }
        if now.service_generation() != self.core.service_generation {
            return Err(StoreError::ConcurrentMutation);
        }

        let audit_candidates = super::super::lifecycle::persist::AuditCandidates::new()?;
        let lease_id = prepared.lease_id().to_owned();
        let session_id = prepared.session_id().to_owned();
        let process_id = prepared.process_id().to_owned();
        let request_id = prepared.execution_request_id().to_owned();
        let expected_lease_row = prepared.committed_lease_row_version();
        let now_monotonic = now.monotonic();
        let event_at = now.wall().clone();
        let now = StoredTimestamp::from_utc(now.wall())?;
        let generation = i64::try_from(self.core.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let lease_id_parsed: LeaseId = lease_id
            .parse()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let Some(mut loaded) = load::lease_by_id(&transaction, lease_id.as_str())? else {
            return Err(StoreError::ConcurrentMutation);
        };
        if loaded.origin_generation != self.core.service_generation
            || loaded.row_version != expected_lease_row
            || loaded.lease.status() != LeaseStatus::Active
            || !matches!(loaded.recovery_state, load_parse::RecoveryState::None)
            || loaded.quarantined
            || !matches!(
                loaded.process_audit,
                load::audit::ProcessAuditProjection::LaunchIntent { .. }
            )
        {
            return Err(StoreError::ConcurrentMutation);
        }
        if now_monotonic < loaded.snapshot.monotonic_high_water() {
            return Err(StoreError::InvalidRequest);
        }

        let profile_uid = loaded.snapshot.profile_uid().clone();

        // A launch abort is a terminal authority failure, not merely a
        // process observation.  The process never reached STARTING, so no
        // external process proof can make the lease reusable.  Revoke the
        // lease in this same transaction before closing its session and
        // releasing capacity.  Keeping any part of the graph active after a
        // consumed launch token would retain authority after a failed spawn.
        loaded
            .lease
            .revoke(LeaseReasonCode::ProcessUnverifiable)
            .map_err(|error| match error {
                LeaseDomainError::InvalidReason { .. } | LeaseDomainError::LeaseNotActive => {
                    StoreError::InvalidTransition
                }
                _ => StoreError::IntegrityCheckFailed,
            })?;
        let after_snapshot = loaded.lease.snapshot();
        let lease_audit_row_version = loaded
            .row_version
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let lease_event_sequence = loaded.next_audit_sequence;

        // Reserve the first audit candidate for the terminal lease event.
        // The process.exited event below consumes a distinct candidate.
        super::super::lifecycle::persist::persist_with_audit_candidates(
            &transaction,
            &loaded,
            &after_snapshot,
            &event_at,
            super::super::lifecycle::persist::AuditActor::Service,
            self.core.service_generation,
            &audit_candidates,
        )?;

        let expected_fence = match loaded.snapshot.persisted_state() {
            crate::automation::lease::PersistedLeaseState::Active(authority)
            | crate::automation::lease::PersistedLeaseState::Renewing { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Error { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Closed { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Revoked { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Expired { authority, .. } => {
                authority.fencing_generation()
            }
            crate::automation::lease::PersistedLeaseState::Requested
            | crate::automation::lease::PersistedLeaseState::Refused(_) => {
                return Err(StoreError::IntegrityCheckFailed);
            }
        };
        let expected_fence =
            i64::try_from(expected_fence.get()).map_err(|_| StoreError::IntegrityCheckFailed)?;

        let session_row: Option<(String, String, i64, i64, i64)> = transaction
            .query_row(
                "SELECT lease_id, state, row_version, observed_fencing_generation,
                        reconnect_permitted
                 FROM lease_sessions
                 WHERE session_id = :session_id AND lease_id = :lease_id
                   AND service_generation = :service_generation",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":service_generation": generation,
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
        let Some((session_lease, session_state, session_version, session_fence, reconnect)) =
            session_row
        else {
            return Err(StoreError::ConcurrentMutation);
        };
        if session_lease != lease_id
            || session_state != "OPEN"
            || session_version != 1
            || session_fence != expected_fence
            || reconnect != 0
        {
            return Err(StoreError::ConcurrentMutation);
        }

        let process_matches: Option<(String, String, String, i64, String, String, i64)> =
            transaction
                .query_row(
                    "SELECT lease_id, session_id, execution_request_id, row_version,
                            state, session_action, observed_fencing_generation
                     FROM lease_processes
                     WHERE process_id = :process_id AND record_format_version = 2
                       AND service_generation = :service_generation
                       AND process_id_number IS NULL
                       AND process_boot_identity IS NULL
                       AND process_start_ticks IS NULL
                       AND executable_digest IS NULL
                       AND executable_device IS NULL
                       AND executable_inode IS NULL
                       AND cgroup_digest IS NULL
                       AND started_at_utc IS NULL
                       AND stop_requested_at_utc IS NULL
                       AND ended_at_utc IS NULL
                       AND exit_code IS NULL AND exit_class IS NULL
                       AND recovery_disposition = 'NONE'",
                    named_params! {
                        ":process_id": process_id.as_str(),
                        ":service_generation": generation,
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
                        ))
                    },
                )
                .optional()
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let Some((
            process_lease,
            process_session,
            process_request,
            process_version,
            state,
            action,
            process_fence,
        )) = process_matches
        else {
            return Err(StoreError::ConcurrentMutation);
        };
        if process_lease != lease_id
            || process_session != session_id
            || process_request != request_id
            || process_version != 1
            || state != "LAUNCH_INTENT"
            || action != "CREATE"
            || process_fence != expected_fence
        {
            return Err(StoreError::ConcurrentMutation);
        }

        let new_process_version = 2_i64;
        let process_update = transaction
            .execute(
                "UPDATE lease_processes SET
                    state = 'EXITED',
                    ended_at_utc = :ended_at_utc,
                    ended_at_seconds = :ended_at_seconds,
                    ended_at_nanos = :ended_at_nanos,
                    exit_class = :exit_class,
                    recovery_disposition = 'NONE',
                    row_version = :new_process_version
                 WHERE process_id = :process_id AND lease_id = :lease_id
                   AND session_id = :session_id
                   AND execution_request_id = :execution_request_id
                   AND service_generation = :service_generation
                   AND state = 'LAUNCH_INTENT' AND row_version = 1
                   AND observed_fencing_generation = :fence
                   AND ended_at_utc IS NULL AND ended_at_seconds IS NULL
                   AND ended_at_nanos IS NULL AND exit_code IS NULL
                   AND exit_class IS NULL AND recovery_disposition = 'NONE'",
                named_params! {
                    ":ended_at_utc": now.wire,
                    ":ended_at_seconds": now.seconds,
                    ":ended_at_nanos": now.nanos,
                    ":exit_class": class.as_str(),
                    ":new_process_version": new_process_version,
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": request_id.as_str(),
                    ":service_generation": generation,
                    ":fence": expected_fence,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if process_update != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let session_update = transaction
            .execute(
                "UPDATE lease_sessions SET
                    state = 'CLOSED',
                    reconnect_permitted = 0,
                    closed_at_utc = :closed_at_utc,
                    closed_at_seconds = :closed_at_seconds,
                    closed_at_nanos = :closed_at_nanos,
                    closed_disposition = 'LEASE_TERMINAL',
                    row_version = 2
                 WHERE session_id = :session_id AND lease_id = :lease_id
                   AND service_generation = :service_generation
                   AND state = 'OPEN' AND row_version = 1
                   AND reconnect_permitted = 0
                   AND closed_at_utc IS NULL AND closed_at_seconds IS NULL
                   AND closed_at_nanos IS NULL AND closed_disposition IS NULL",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":service_generation": generation,
                    ":closed_at_utc": now.wire,
                    ":closed_at_seconds": now.seconds,
                    ":closed_at_nanos": now.nanos,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if session_update != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let session_revision = transaction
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
                   AND state = 'CLOSED' AND row_version = 2",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":service_generation": generation,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if session_revision != 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let revision_insert = transaction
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
                    lp.session_id, :session_row_version, lp.session_action, lp.row_version,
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
                   AND lp.row_version = :process_row_version",
                named_params! {
                    ":session_row_version": 2_i64,
                    ":process_row_version": new_process_version,
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": request_id.as_str(),
                    ":service_generation": generation,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if revision_insert != 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let audit_id = audit_candidates
            .as_slice()
            .iter()
            .find(|candidate| {
                transaction
                    .query_row(
                        "SELECT COUNT(*) FROM audit_events WHERE audit_event_id = ?1",
                        [candidate.as_str()],
                        |row| row.get::<_, i64>(0),
                    )
                    .is_ok_and(|count| count == 0)
            })
            .cloned()
            .ok_or(StoreError::IdentifierCollision)?;

        let detail_insert = transaction
            .execute(
                "INSERT INTO process_event_details (
                    audit_event_id, lease_id, process_id, record_format_version,
                    session_id, execution_request_id, process_row_version,
                    session_row_version, exit_class
                 ) VALUES (
                    :audit_id, :lease_id, :process_id, 2, :session_id,
                    :execution_request_id, :process_row_version, 2, :exit_class)",
                named_params! {
                    ":audit_id": audit_id.as_str(),
                    ":lease_id": lease_id.as_str(),
                    ":process_id": process_id.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": request_id.as_str(),
                    ":process_row_version": new_process_version,
                    ":exit_class": class.as_str(),
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if detail_insert != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let new_lease_version = i64::try_from(
            lease_audit_row_version
                .checked_add(1)
                .ok_or(StoreError::IntegrityCheckFailed)?,
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let next_sequence = i64::try_from(
            loaded
                .next_audit_sequence
                .checked_add(2)
                .ok_or(StoreError::IntegrityCheckFailed)?,
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let lease_update = transaction
            .execute(
                "UPDATE leases SET row_version = :new_row_version,
                    next_audit_sequence = :next_sequence
                WHERE lease_id = :lease_id AND row_version = :old_row_version
                   AND next_audit_sequence = :old_sequence",
                named_params! {
                    ":new_row_version": new_lease_version,
                    ":next_sequence": next_sequence,
                    ":lease_id": lease_id.as_str(),
                    ":old_row_version": i64::try_from(lease_audit_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":old_sequence": i64::try_from(
                        lease_event_sequence
                            .checked_add(1)
                            .ok_or(StoreError::IntegrityCheckFailed)?,
                    )
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if lease_update != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let policy_digest = match loaded.snapshot.persisted_state() {
            crate::automation::lease::PersistedLeaseState::Active(authority)
            | crate::automation::lease::PersistedLeaseState::Renewing { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Error { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Closed { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Revoked { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Expired { authority, .. } => {
                authority.effective_policy_digest().to_string()
            }
            crate::automation::lease::PersistedLeaseState::Requested
            | crate::automation::lease::PersistedLeaseState::Refused(_) => {
                return Err(StoreError::IntegrityCheckFailed);
            }
        };
        let audit_insert = transaction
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
                    'process.exited', 'failed', l.status, l.recovery_state, l.quarantined,
                    :event_at_utc, :event_at_seconds, :event_at_nanos, 'service',
                    r.client_request_id, l.tenant_id, l.work_order_id, l.work_order_digest,
                    l.run_id, l.attempt_id, l.role, l.provider, l.profile_uid, l.profile_ref,
                    l.repository_id, l.workspace_id, l.environment, l.authenticated_caller,
                    l.host_identity, l.fencing_generation, :policy_digest,
                    l.refusal_code, l.reason_code
                 FROM leases l JOIN lease_requests r ON r.request_record_id = l.request_record_id
                 WHERE l.lease_id = :lease_id",
                named_params! {
                    ":audit_id": audit_id.as_str(),
                    ":sequence": i64::try_from(
                        lease_event_sequence
                            .checked_add(1)
                            .ok_or(StoreError::IntegrityCheckFailed)?,
                    )
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    ":service_generation": generation,
                    ":event_at_utc": now.wire,
                    ":event_at_seconds": now.seconds,
                    ":event_at_nanos": now.nanos,
                    ":policy_digest": policy_digest,
                    ":lease_id": lease_id.as_str(),
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if audit_insert != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let released_count =
            super::super::capacity::release_if_resolved(&transaction, &lease_id_parsed, &event_at)?;
        if released_count != 4 {
            return Err(StoreError::IntegrityCheckFailed);
        }

        load::validate_all_leases(&transaction)?;

        // The child is already gone (or was never spawned); consume the
        // launch authority before commit so a commit failure cannot re-launch.
        prepared.mark_commit_attempted();
        transaction.commit().map_err(|_| {
            self.core.durability_uncertain = true;
            self.core
                .latch_profile_cleanup(loaded.snapshot.profile_uid().clone());
            StoreError::DatabaseUnavailable
        })?;

        if let Err(error) = self
            .core
            .post_terminal_cleanup(&lease_id_parsed, &profile_uid)
        {
            self.core.latch_cleanup_failure(profile_uid, error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::automation::{
        contracts::IsolationClassification, policy::test_support::effective_policy,
    };
    use crate::model::AutomationConcurrencyMode;

    use super::super::super::activation_lifecycle_tests::{
        Fixture, begin, caller, clock, host, resolution,
    };
    use super::super::super::process_heartbeat_tests::prepare_and_get_token;
    use super::*;

    #[test]
    fn prepared_launch_abort_is_terminal_and_redacts_birth() {
        let fixture = Fixture::new();
        let mut store = fixture.ready();
        let request = fixture.request("01ARZ3NDEKTSV4RRFFQ69G5FC1");
        let authenticated_caller = caller();
        let authenticated_host = host();
        let (lease_id, requested_version) = begin(&mut store, &request, 100);
        let policy = effective_policy(
            &request,
            &authenticated_caller,
            &authenticated_host,
            AutomationConcurrencyMode::Exclusive,
            IsolationClassification::CredentialIsolated,
            None,
            [3, 4, 5, 6],
        );
        let request_control = crate::automation::store::AuthenticatedRequestControl::new(
            &lease_id,
            requested_version,
            &authenticated_caller,
            &authenticated_host,
        );
        store
            .activate_requested(
                &request_control,
                &policy,
                resolution('7', IsolationClassification::CredentialIsolated),
                &clock(&store, "2026-08-22T10:00:03Z", 101),
            )
            .unwrap_or_else(|error| panic!("activate: {error:?}"));

        let mut prepared = prepare_and_get_token(
            &mut store,
            lease_id.as_str(),
            requested_version + 1,
            &request,
            "abort-test-001",
        );
        let process_id = prepared.process_id().to_owned();
        record_abort_for_test(&mut store, &mut prepared);

        assert!(!prepared.is_available());
        let row: (String, i64, Option<String>, Option<i64>, i64) = store
            .test_connection()
            .query_row(
                "SELECT state, row_version, exit_class, process_id_number,
                        (SELECT COUNT(*) FROM lease_process_revisions r
                         WHERE r.process_id = lease_processes.process_id)
                 FROM lease_processes WHERE process_id = ?1",
                [&process_id],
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
            .unwrap_or_else(|error| panic!("process query: {error}"));
        assert_eq!(row.0, "EXITED");
        assert_eq!(row.1, 2);
        assert_eq!(row.2.as_deref(), Some("NEVER_STARTED"));
        assert_eq!(row.3, None);
        assert_eq!(row.4, 2);

        let terminal: (String, i64, i64, String, i64, i64) = store
            .test_connection()
            .query_row(
                "SELECT l.status, l.row_version, l.next_audit_sequence,
                        s.state, s.row_version,
                        (SELECT COUNT(*) FROM capacity_reservations c
                         WHERE c.lease_id = l.lease_id AND c.state = 'RELEASED')
                 FROM leases l
                 JOIN lease_sessions s ON s.lease_id = l.lease_id
                 WHERE l.lease_id = (SELECT lease_id FROM lease_processes WHERE process_id = ?1)",
                [&process_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap_or_else(|error| panic!("terminal graph query: {error}"));
        assert_eq!(terminal, ("REVOKED".into(), 6, 6, "CLOSED".into(), 2, 4));

        let audit: (String, String, String) = store
            .test_connection()
            .query_row(
                "SELECT ae.event_type, ae.outcome, pd.exit_class
                 FROM audit_events ae
                 JOIN process_event_details pd ON pd.audit_event_id = ae.audit_event_id
                 WHERE pd.process_id = ?1 AND ae.event_type = 'process.exited'",
                [&process_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap_or_else(|error| panic!("audit query: {error}"));
        assert_eq!(
            audit,
            (
                "process.exited".into(),
                "failed".into(),
                "NEVER_STARTED".into()
            )
        );
    }

    fn record_abort_for_test(
        store: &mut super::super::super::ReadyStore,
        prepared: &mut PreparedExecution,
    ) {
        let now = clock(store, "2026-08-22T10:00:05Z", 103);
        store
            .record_launch_abort(prepared, &now, LaunchAbortClass::NeverStarted)
            .unwrap_or_else(|error| panic!("record launch abort: {error:?}"));
    }

    #[test]
    fn launch_abort_class_names_are_canonical() {
        assert_eq!(LaunchAbortClass::NeverStarted.as_str(), "NEVER_STARTED");
        assert_eq!(LaunchAbortClass::LaunchFailed.as_str(), "LAUNCH_FAILED");
    }
}
