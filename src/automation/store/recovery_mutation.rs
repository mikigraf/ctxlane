use std::collections::BTreeMap;

use rusqlite::TransactionBehavior;

use crate::{
    automation::{
        contracts::{LeaseId, LeaseReasonCode, LeaseStatus, Provider, RefusalCode, UtcTimestamp},
        lease::LeaseDomainError,
    },
    config::{
        MetadataStore, ProfileAutomationFenceAliasExtension,
        ProfileAutomationRecoveryFencePreparation, extend_profile_automation_recovery_fence_alias,
        prepare_profile_automation_recovery_fence,
    },
    model::{ProfileId, ProfileUid},
};

#[cfg(target_os = "linux")]
use crate::automation::lease::PersistedLeaseState;

use super::{
    RecoveringStore, RecoveryMutationResult, StoreError, capacity,
    fence::fence_store_error,
    ids::{AUDIT_PREFIX, allocate_id},
    lifecycle::persist::{self, AuditActor},
    load,
    load_parse::{RecoveryState, parse_recovery_state, parse_status},
    records::StoredTimestamp,
};

#[derive(Clone, Eq, PartialEq)]
struct RecoveryIdentity {
    status: LeaseStatus,
    profile_ref: ProfileId,
    profile_uid: ProfileUid,
    provider: Provider,
}

#[derive(Clone, Eq, PartialEq)]
struct RecoveryLiveEvidence {
    capacity: bool,
    process: bool,
    session: bool,
}

#[derive(Clone, Eq, PartialEq)]
struct RecoveryBlocker {
    lease_id: LeaseId,
    status: LeaseStatus,
    profile_ref: ProfileId,
    provider: Provider,
    row_version: u64,
    recovery_state: RecoveryState,
    quarantined: bool,
    live_evidence: RecoveryLiveEvidence,
}

struct RecoveryPreflight {
    identity: RecoveryIdentity,
    blockers: Vec<RecoveryBlocker>,
}

struct AliasRequirement {
    profile_ref: ProfileId,
    extensible: bool,
}

impl RecoveringStore {
    /// Quarantine one prior-generation lease before a recovery resolver is
    /// allowed to inspect its process.  This is deliberately a separate
    /// kernel from startup readiness: admission must be an exact CAS over the
    /// lease, session, and process rows, and all three v4 revision snapshots
    /// plus the lease audit event must commit together.
    pub(in crate::automation::store) fn quarantine_prior_process(
        &mut self,
        process_id: &str,
        now: &UtcTimestamp,
    ) -> Result<RecoveryMutationResult, StoreError> {
        let observed = StoredTimestamp::from_utc(now)?;
        let generation = self.core.service_generation;
        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        let (lease_id_text, expected_lease_row_version): (String, i64) = transaction
            .query_row(
                "SELECT l.lease_id, l.row_version
                 FROM lease_processes p JOIN leases l ON l.lease_id = p.lease_id
                 WHERE p.process_id = ?1 AND p.record_format_version = 2",
                [process_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => StoreError::InvalidTransition,
                _ => StoreError::IntegrityCheckFailed,
            })?;
        let lease_id =
            LeaseId::parse(lease_id_text).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let expected_lease_row_version = u64::try_from(expected_lease_row_version)
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let loaded = load::lease_by_id(&transaction, lease_id.as_str())?
            .ok_or(StoreError::InvalidTransition)?;
        if loaded.origin_generation.get() >= generation.get() {
            return Err(StoreError::InvalidTransition);
        }
        if loaded.row_version != expected_lease_row_version {
            return Err(StoreError::ConcurrentMutation);
        }
        let origin_generation = i64::try_from(loaded.origin_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let (session_id, session_row_version, loaded_process_id, process_row_version): (
            String,
            i64,
            String,
            i64,
        ) = transaction
            .query_row(
                "SELECT s.session_id, s.row_version, p.process_id, p.row_version
                 FROM lease_sessions s
                 JOIN lease_processes p ON p.session_id = s.session_id
                 WHERE s.lease_id = ?1 AND s.state <> 'CLOSED'
                   AND p.lease_id = ?1 AND p.state <> 'EXITED'
                   AND s.service_generation = ?2 AND p.service_generation = ?2
                   AND p.process_id = ?3",
                rusqlite::params![lease_id.as_str(), origin_generation, process_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => StoreError::InvalidTransition,
                _ => StoreError::IntegrityCheckFailed,
            })?;

        let (process_state, process_disposition, session_state): (String, String, String) =
            transaction
                .query_row(
                    "SELECT p.state, p.recovery_disposition, s.state
                     FROM lease_processes p JOIN lease_sessions s ON s.session_id = p.session_id
                     WHERE p.process_id = ?1",
                    [loaded_process_id.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if loaded.recovery_state == RecoveryState::Required
            && loaded.quarantined
            && matches!(process_state.as_str(), "QUARANTINED" | "RECOVERY_REQUIRED")
            && process_disposition == "UNVERIFIABLE"
            && matches!(session_state.as_str(), "QUARANTINED" | "RECOVERY_REQUIRED")
        {
            transaction
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(RecoveryMutationResult::new(
                loaded.lease.status(),
                loaded.row_version,
                0,
                false,
            ));
        }
        if !matches!(loaded.recovery_state, RecoveryState::None) || loaded.quarantined {
            return Err(StoreError::RecoveryRequired);
        }

        let session_next = session_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;
        let process_next = process_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;
        let session_changed = transaction
            .execute(
                "UPDATE lease_sessions SET state = 'QUARANTINED',
                        reconnect_permitted = 0, row_version = ?1
                 WHERE session_id = ?2 AND lease_id = ?3
                   AND service_generation = ?4 AND row_version = ?5
                   AND state <> 'CLOSED'",
                rusqlite::params![
                    session_next,
                    session_id,
                    lease_id.as_str(),
                    origin_generation,
                    session_row_version,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if session_changed != 1 {
            return Err(StoreError::ConcurrentMutation);
        }
        insert_quarantined_session_revision(&transaction, &session_id, session_next)?;

        let process_changed = transaction
            .execute(
                "UPDATE lease_processes SET state = 'QUARANTINED',
                        recovery_disposition = 'UNVERIFIABLE', row_version = ?1
                 WHERE process_id = ?2 AND lease_id = ?3 AND session_id = ?4
                   AND service_generation = ?5 AND row_version = ?6
                   AND state <> 'EXITED' AND recovery_disposition IN ('NONE', 'UNVERIFIABLE')",
                rusqlite::params![
                    process_next,
                    loaded_process_id.as_str(),
                    lease_id.as_str(),
                    session_id.as_str(),
                    origin_generation,
                    process_row_version,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if process_changed != 1 {
            return Err(StoreError::ConcurrentMutation);
        }
        insert_quarantined_process_revision(
            &transaction,
            &loaded_process_id,
            process_next,
            session_next,
        )?;

        let lease_next = expected_lease_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;
        let lease_next_i64 =
            i64::try_from(lease_next).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let sequence = loaded.next_audit_sequence;
        let sequence_next = sequence
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let audit_id = allocate_id(
            &transaction,
            AUDIT_PREFIX,
            "SELECT EXISTS(SELECT 1 FROM audit_events WHERE audit_event_id = ?1)",
        )?;
        let lease_changed = transaction
            .execute(
                "UPDATE leases SET recovery_state = 'REQUIRED', quarantined = 1,
                        row_version = ?1, next_audit_sequence = ?2
                 WHERE lease_id = ?3 AND service_generation = ?4
                   AND row_version = ?5 AND next_audit_sequence = ?6
                   AND recovery_state = 'NONE' AND quarantined = 0",
                rusqlite::params![
                    lease_next_i64,
                    i64::try_from(sequence_next).map_err(|_| StoreError::IntegrityCheckFailed)?,
                    lease_id.as_str(),
                    origin_generation,
                    i64::try_from(expected_lease_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    i64::try_from(sequence).map_err(|_| StoreError::IntegrityCheckFailed)?,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if lease_changed != 1 {
            return Err(StoreError::ConcurrentMutation);
        }
        insert_quarantine_audit(
            &transaction,
            &audit_id,
            &lease_id,
            sequence,
            generation,
            &observed,
        )?;
        load::validate_all_leases(&transaction)?;
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        Ok(RecoveryMutationResult::new(
            loaded.lease.status(),
            lease_next,
            0,
            true,
        ))
    }

    /// Abort a prior-generation launch intent that never acquired birth
    /// evidence.  A launch intent has no process identity to hand to the
    /// pidfd supervisor, so it follows the durable launch-abort path instead
    /// of pretending that a PID can be inspected.  The lease is revoked with
    /// `ServiceRecovery`, the session/process rows are closed atomically, and
    /// capacity is released only after the complete graph is terminal.
    #[cfg(target_os = "linux")]
    pub(in crate::automation::store) fn abort_prior_launch(
        &mut self,
        process_id: &str,
        now: &UtcTimestamp,
    ) -> Result<RecoveryMutationResult, StoreError> {
        let observed = StoredTimestamp::from_utc(now)?;
        let audit_candidates = persist::AuditCandidates::new()?;
        let generation = self.core.service_generation;
        let generation_i64 =
            i64::try_from(generation.get()).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let (lease_id_text, session_id, request_id, process_row_version, session_row_version): (
            String,
            String,
            String,
            i64,
            i64,
        ) = transaction
            .query_row(
                "SELECT p.lease_id, p.session_id, p.execution_request_id,
                        p.row_version, s.row_version
                 FROM lease_processes p
                 JOIN lease_sessions s ON s.session_id = p.session_id
                 WHERE p.process_id = ?1 AND p.record_format_version = 2
                   AND p.service_generation < ?2
                   AND p.state = 'LAUNCH_INTENT'
                   AND p.session_action = 'CREATE'
                   AND p.recovery_disposition = 'NONE'
                   AND p.process_id_number IS NULL
                   AND p.process_boot_identity IS NULL
                   AND p.process_start_ticks IS NULL
                   AND p.executable_digest IS NULL
                   AND p.executable_device IS NULL
                   AND p.executable_inode IS NULL
                   AND p.cgroup_digest IS NULL
                   AND p.started_at_utc IS NULL
                   AND p.started_at_seconds IS NULL
                   AND p.started_at_nanos IS NULL
                   AND p.heartbeat_at_utc IS NULL
                   AND p.heartbeat_at_seconds IS NULL
                   AND p.heartbeat_at_nanos IS NULL
                   AND p.heartbeat_monotonic_nanos IS NULL
                   AND p.heartbeat_service_generation IS NULL
                   AND p.stop_requested_at_utc IS NULL
                   AND p.stop_requested_at_seconds IS NULL
                   AND p.stop_requested_at_nanos IS NULL
                   AND p.ended_at_utc IS NULL
                   AND p.ended_at_seconds IS NULL
                   AND p.ended_at_nanos IS NULL
                   AND p.exit_code IS NULL AND p.exit_class IS NULL
                   AND s.state = 'OPEN' AND s.reconnect_permitted = 0",
                rusqlite::params![process_id, generation_i64],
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
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => StoreError::InvalidTransition,
                _ => StoreError::IntegrityCheckFailed,
            })?;
        let lease_id: LeaseId = lease_id_text
            .parse()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let process_row_version =
            u64::try_from(process_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let session_row_version =
            u64::try_from(session_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let mut loaded = load::lease_by_id(&transaction, lease_id.as_str())?
            .ok_or(StoreError::ConcurrentMutation)?;
        if loaded.origin_generation.get() >= generation.get()
            || loaded.recovery_state != RecoveryState::None
            || loaded.quarantined
            || !matches!(
                loaded.process_audit,
                load::audit::ProcessAuditProjection::LaunchIntent { .. }
            )
        {
            return Err(StoreError::ConcurrentMutation);
        }
        if loaded.lease.status() != LeaseStatus::Active {
            return Err(StoreError::InvalidTransition);
        }

        loaded
            .lease
            .revoke(LeaseReasonCode::ServiceRecovery)
            .map_err(|_| StoreError::InvalidTransition)?;
        let after_snapshot = loaded.lease.snapshot();
        let lease_row_version = loaded
            .row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;
        persist::persist_with_audit_candidates(
            &transaction,
            &loaded,
            &after_snapshot,
            now,
            AuditActor::Service,
            generation,
            &audit_candidates,
        )?;

        let process_next = process_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;
        let session_next = session_row_version
            .checked_add(1)
            .ok_or(StoreError::ConcurrentMutation)?;
        let process_next_i64 =
            i64::try_from(process_next).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let session_next_i64 =
            i64::try_from(session_next).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let process_changed = transaction
            .execute(
                "UPDATE lease_processes SET state = 'EXITED',
                        ended_at_utc = ?1, ended_at_seconds = ?2, ended_at_nanos = ?3,
                        exit_class = 'NEVER_STARTED', recovery_disposition = 'VERIFIED_ABSENT',
                        row_version = ?4
                 WHERE process_id = ?5 AND lease_id = ?6 AND session_id = ?7
                   AND execution_request_id = ?8 AND state = 'LAUNCH_INTENT'
                   AND row_version = ?9 AND recovery_disposition = 'NONE'",
                rusqlite::params![
                    observed.wire,
                    observed.seconds,
                    observed.nanos,
                    process_next_i64,
                    process_id,
                    lease_id.as_str(),
                    session_id,
                    request_id,
                    i64::try_from(process_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if process_changed != 1 {
            return Err(StoreError::ConcurrentMutation);
        }
        let session_changed = transaction
            .execute(
                "UPDATE lease_sessions SET state = 'CLOSED', reconnect_permitted = 0,
                        closed_at_utc = ?1, closed_at_seconds = ?2, closed_at_nanos = ?3,
                        closed_disposition = 'RECOVERY', row_version = ?4
                 WHERE session_id = ?5 AND lease_id = ?6 AND state = 'OPEN'
                   AND row_version = ?7 AND reconnect_permitted = 0
                   AND closed_at_utc IS NULL AND closed_at_seconds IS NULL
                   AND closed_at_nanos IS NULL AND closed_disposition IS NULL",
                rusqlite::params![
                    observed.wire,
                    observed.seconds,
                    observed.nanos,
                    session_next_i64,
                    session_id,
                    lease_id.as_str(),
                    i64::try_from(session_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if session_changed != 1 {
            return Err(StoreError::ConcurrentMutation);
        }
        insert_prior_launch_session_revision(&transaction, &session_id, session_next_i64)?;
        insert_prior_launch_process_revision(
            &transaction,
            process_id,
            process_next_i64,
            session_next_i64,
        )?;

        let process_audit_id = allocate_id(
            &transaction,
            AUDIT_PREFIX,
            "SELECT EXISTS(SELECT 1 FROM audit_events WHERE audit_event_id = ?1)",
        )?;
        let detail_insert = transaction
            .execute(
                "INSERT INTO process_event_details (
                    audit_event_id, lease_id, process_id, record_format_version,
                    session_id, execution_request_id, process_row_version,
                    session_row_version, exit_class
                 ) VALUES (?1, ?2, ?3, 2, ?4, ?5, ?6, ?7, 'NEVER_STARTED')",
                rusqlite::params![
                    process_audit_id,
                    lease_id.as_str(),
                    process_id,
                    session_id,
                    request_id,
                    process_next_i64,
                    session_next_i64,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if detail_insert != 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let process_sequence = loaded
            .next_audit_sequence
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let policy_digest = match after_snapshot.persisted_state() {
            PersistedLeaseState::Revoked { authority, .. } => {
                authority.effective_policy_digest().to_string()
            }
            _ => return Err(StoreError::IntegrityCheckFailed),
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
                 ) SELECT ?1, l.lease_id, ?2, ?3, 'process.exited', 'failed',
                    l.status, l.recovery_state, l.quarantined,
                    ?4, ?5, ?6, 'service', r.client_request_id, l.tenant_id,
                    l.work_order_id, l.work_order_digest, l.run_id, l.attempt_id,
                    l.role, l.provider, l.profile_uid, l.profile_ref,
                    l.repository_id, l.workspace_id, l.environment,
                    l.authenticated_caller, l.host_identity, l.fencing_generation,
                    ?7, l.refusal_code, l.reason_code
                 FROM leases l JOIN lease_requests r ON r.request_record_id = l.request_record_id
                 WHERE l.lease_id = ?8 AND l.row_version = ?9",
                rusqlite::params![
                    process_audit_id,
                    i64::try_from(process_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    generation_i64,
                    observed.wire,
                    observed.seconds,
                    observed.nanos,
                    policy_digest,
                    lease_id.as_str(),
                    i64::try_from(lease_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if audit_insert != 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let next_sequence = process_sequence
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let sequence_update = transaction
            .execute(
                "UPDATE leases SET next_audit_sequence = ?1
                 WHERE lease_id = ?2 AND row_version = ?3
                   AND next_audit_sequence = ?4",
                rusqlite::params![
                    i64::try_from(next_sequence).map_err(|_| StoreError::IntegrityCheckFailed)?,
                    lease_id.as_str(),
                    i64::try_from(lease_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    i64::try_from(process_sequence)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                ],
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if sequence_update != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        let released = capacity::release_if_resolved(&transaction, &lease_id, now)?;
        if released != 4 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        load::validate_all_leases(&transaction)?;
        let profile_uid = loaded.snapshot.profile_uid().clone();
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if let Err(error) = self.core.post_terminal_cleanup(&lease_id, &profile_uid) {
            self.core.latch_cleanup_failure(profile_uid, error);
        }
        Ok(RecoveryMutationResult::new(
            LeaseStatus::Revoked,
            lease_row_version,
            released,
            true,
        ))
    }

    /// Terminalize one clean prior-generation lease without ever resuming its
    /// authority. A historical profile fence is held before BEGIN IMMEDIATE.
    pub(in crate::automation::store) fn terminalize_prior_generation(
        &mut self,
        lease_id: &LeaseId,
        expected_row_version: u64,
        now: &UtcTimestamp,
    ) -> Result<RecoveryMutationResult, StoreError> {
        let preflight = self.recovery_preflight(lease_id, expected_row_version)?;
        let identity = &preflight.identity;
        let created_fence = self.ensure_recovery_fence(&preflight)?;

        let generation = self.core.service_generation;
        let mut commit_attempted = false;
        let mutation = (|| {
            let transaction = self
                .core
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            if recovery_blockers(&transaction, &identity.profile_uid)? != preflight.blockers {
                return Err(StoreError::ConcurrentMutation);
            }
            let mut loaded = load::lease_by_id(&transaction, lease_id.as_str())?
                .ok_or(StoreError::InvalidTransition)?;
            require_recovery_candidate(
                &transaction,
                &loaded,
                lease_id,
                expected_row_version,
                generation,
            )?;
            if loaded.lease.status() != identity.status
                || loaded.snapshot.profile_uid() != &identity.profile_uid
                || loaded.snapshot.profile_ref().as_str() != identity.profile_ref.to_string()
                || loaded.snapshot.provider() != identity.provider
            {
                return Err(StoreError::ConcurrentMutation);
            }

            let prior = loaded.lease.status();
            let mut row_version = match prior {
                LeaseStatus::Requested => {
                    loaded
                        .lease
                        .refuse(RefusalCode::ProfileNotReady)
                        .map_err(domain_integrity)?;
                    persist_recovery_transition(&transaction, &loaded, now, generation)?
                }
                LeaseStatus::Active | LeaseStatus::Renewing | LeaseStatus::Error => {
                    loaded
                        .lease
                        .revoke(LeaseReasonCode::ServiceRecovery)
                        .map_err(domain_integrity)?;
                    persist_recovery_transition(&transaction, &loaded, now, generation)?
                }
                LeaseStatus::Closed
                | LeaseStatus::Revoked
                | LeaseStatus::Expired
                | LeaseStatus::Refused => loaded.row_version,
            };
            let released = capacity::release_recovery_if_resolved(&transaction, lease_id, now)?;
            if prior == loaded.lease.status() && released != 0 {
                row_version = bump_row_version(&transaction, lease_id, expected_row_version)?;
            }
            let status = loaded.lease.status();
            commit_attempted = true;
            transaction
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            Ok((prior, status, row_version, released))
        })();
        let (prior, status, row_version, released) = match mutation {
            Ok(result) => result,
            Err(error) => {
                if commit_attempted {
                    self.core
                        .latch_profile_cleanup(identity.profile_uid.clone());
                } else if created_fence
                    && let Err(cleanup) = self.core.try_clear_profile_fence(&identity.profile_uid)
                {
                    return Err(cleanup);
                }
                return Err(error);
            }
        };

        let changed = status != prior || released != 0;
        let mut result = RecoveryMutationResult::new(status, row_version, released, changed);
        if let Err(error) = self
            .core
            .post_terminal_cleanup(lease_id, &identity.profile_uid)
        {
            self.core
                .latch_cleanup_failure(identity.profile_uid.clone(), error);
            result.mark_cleanup_deferred();
        }
        Ok(result)
    }

    fn recovery_preflight(
        &mut self,
        lease_id: &LeaseId,
        expected_row_version: u64,
    ) -> Result<RecoveryPreflight, StoreError> {
        let transaction = self
            .core
            .connection
            .unchecked_transaction()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        let loaded = load::lease_by_id(&transaction, lease_id.as_str())?
            .ok_or(StoreError::InvalidTransition)?;
        require_recovery_candidate(
            &transaction,
            &loaded,
            lease_id,
            expected_row_version,
            self.core.service_generation,
        )?;
        let identity = RecoveryIdentity {
            status: loaded.lease.status(),
            profile_ref: loaded
                .snapshot
                .profile_ref()
                .as_str()
                .parse()
                .map_err(|_| StoreError::IntegrityCheckFailed)?,
            profile_uid: loaded.snapshot.profile_uid().clone(),
            provider: loaded.snapshot.provider(),
        };
        let blockers = recovery_blockers(&transaction, &identity.profile_uid)?;
        if blockers
            .iter()
            .any(|blocker| blocker.provider != identity.provider)
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(RecoveryPreflight { identity, blockers })
    }

    fn ensure_recovery_fence(&mut self, preflight: &RecoveryPreflight) -> Result<bool, StoreError> {
        let identity = &preflight.identity;
        if self
            .core
            .profile_fence_busy
            .contains_key(&identity.profile_uid)
            && self.core.try_clear_profile_fence(&identity.profile_uid)?
        {
            self.core
                .latch_profile_cleanup(identity.profile_uid.clone());
            return Err(StoreError::IntegrityCheckFailed);
        }
        let created = if self.core.profile_fences.contains_key(&identity.profile_uid) {
            false
        } else {
            if !matches!(
                identity.status,
                LeaseStatus::Requested | LeaseStatus::Refused
            ) {
                self.core
                    .latch_profile_cleanup(identity.profile_uid.clone());
                return Err(StoreError::RecoveryRequired);
            }
            self.prepare_missing_recovery_fence(identity)?;
            true
        };
        self.extend_recovery_blocker_aliases(preflight)?;
        Ok(created)
    }

    fn prepare_missing_recovery_fence(
        &mut self,
        identity: &RecoveryIdentity,
    ) -> Result<(), StoreError> {
        let metadata = MetadataStore::new(self.core.paths.clone());
        match prepare_profile_automation_recovery_fence(
            &metadata,
            &self.core.installation_uid,
            &identity.profile_ref,
            identity.provider,
            &identity.profile_uid,
        )
        .map_err(fence_store_error)?
        {
            ProfileAutomationRecoveryFencePreparation::Prepared(guard) => {
                self.core.retain_fence(identity.profile_uid.clone(), guard)
            }
            ProfileAutomationRecoveryFencePreparation::Busy => Err(StoreError::ServiceBusy),
            ProfileAutomationRecoveryFencePreparation::CleanupBusy(guard) => {
                self.core
                    .retain_busy_fence(identity.profile_uid.clone(), guard);
                Err(StoreError::ServiceBusy)
            }
            ProfileAutomationRecoveryFencePreparation::CleanupDeferred(failure) => {
                self.core
                    .retain_fence_failure(identity.profile_uid.clone(), failure);
                Err(StoreError::UnsafeStorage)
            }
        }
    }

    fn extend_recovery_blocker_aliases(
        &mut self,
        preflight: &RecoveryPreflight,
    ) -> Result<(), StoreError> {
        let identity = &preflight.identity;
        let requirements = alias_requirements(preflight);
        for requirement in requirements.values() {
            let represented = self
                .core
                .profile_fences
                .get(&identity.profile_uid)
                .is_some_and(|fence| {
                    fence
                        .validate_recovery_binding(
                            &self.core.installation_uid,
                            &requirement.profile_ref,
                            identity.provider,
                            &identity.profile_uid,
                        )
                        .is_ok()
                });
            if represented {
                continue;
            }
            if !requirement.extensible {
                self.core
                    .latch_profile_cleanup(identity.profile_uid.clone());
                return Err(StoreError::UnsafeStorage);
            }
            self.extend_one_recovery_alias(identity, &requirement.profile_ref)?;
        }
        Ok(())
    }

    fn extend_one_recovery_alias(
        &mut self,
        identity: &RecoveryIdentity,
        profile_ref: &ProfileId,
    ) -> Result<(), StoreError> {
        let guard = self
            .core
            .profile_fences
            .remove(&identity.profile_uid)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let metadata = MetadataStore::new(self.core.paths.clone());
        match extend_profile_automation_recovery_fence_alias(
            &metadata,
            &self.core.installation_uid,
            profile_ref,
            identity.provider,
            &identity.profile_uid,
            guard,
        ) {
            Ok(ProfileAutomationFenceAliasExtension::Extended(guard)) => {
                self.core.retain_fence(identity.profile_uid.clone(), guard)
            }
            Ok(ProfileAutomationFenceAliasExtension::Busy(guard)) => {
                self.core
                    .retain_fence(identity.profile_uid.clone(), guard)?;
                Err(StoreError::ServiceBusy)
            }
            Ok(ProfileAutomationFenceAliasExtension::CleanupDeferred(failure)) => {
                self.core
                    .retain_fence_failure(identity.profile_uid.clone(), failure);
                Err(StoreError::UnsafeStorage)
            }
            Err(error) => {
                self.core
                    .latch_profile_cleanup(identity.profile_uid.clone());
                Err(fence_store_error(error))
            }
        }
    }
}

fn alias_requirements(preflight: &RecoveryPreflight) -> BTreeMap<String, AliasRequirement> {
    let mut requirements = BTreeMap::new();
    insert_alias_requirement(
        &mut requirements,
        &preflight.identity.profile_ref,
        preflight.identity.status,
    );
    for blocker in &preflight.blockers {
        insert_alias_requirement(&mut requirements, &blocker.profile_ref, blocker.status);
    }
    requirements
}

fn insert_alias_requirement(
    requirements: &mut BTreeMap<String, AliasRequirement>,
    profile_ref: &ProfileId,
    status: LeaseStatus,
) {
    let extensible = matches!(status, LeaseStatus::Requested | LeaseStatus::Refused);
    requirements
        .entry(profile_ref.to_string())
        .and_modify(|requirement| requirement.extensible &= extensible)
        .or_insert_with(|| AliasRequirement {
            profile_ref: profile_ref.clone(),
            extensible,
        });
}

fn recovery_blockers(
    transaction: &rusqlite::Transaction<'_>,
    profile_uid: &ProfileUid,
) -> Result<Vec<RecoveryBlocker>, StoreError> {
    let mut statement = transaction
        .prepare(
            "SELECT l.lease_id, l.status, l.profile_ref, l.provider, l.row_version,
                    l.recovery_state, l.quarantined,
                    EXISTS(SELECT 1 FROM capacity_reservations c
                           WHERE c.lease_id = l.lease_id AND c.state <> 'RELEASED'),
                    EXISTS(SELECT 1 FROM lease_processes p
                           WHERE p.lease_id = l.lease_id AND p.state <> 'EXITED'),
                    EXISTS(SELECT 1 FROM lease_sessions s
                           WHERE s.lease_id = l.lease_id AND s.state <> 'CLOSED')
             FROM leases l
             WHERE l.profile_uid = ?1
               AND (l.status IN ('REQUESTED', 'ACTIVE', 'RENEWING', 'ERROR')
                    OR l.recovery_state <> 'NONE' OR l.quarantined = 1
                    OR EXISTS(SELECT 1 FROM capacity_reservations c
                              WHERE c.lease_id = l.lease_id AND c.state <> 'RELEASED')
                    OR EXISTS(SELECT 1 FROM lease_processes p
                              WHERE p.lease_id = l.lease_id AND p.state <> 'EXITED')
                    OR EXISTS(SELECT 1 FROM lease_sessions s
                              WHERE s.lease_id = l.lease_id AND s.state <> 'CLOSED'))
             ORDER BY l.lease_id",
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let rows = statement
        .query_map([profile_uid.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, bool>(6)?,
                row.get::<_, bool>(7)?,
                row.get::<_, bool>(8)?,
                row.get::<_, bool>(9)?,
            ))
        })
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);
    rows.into_iter()
        .map(
            |(
                lease_id,
                status,
                profile_ref,
                provider,
                row_version,
                recovery_state,
                quarantined,
                live_capacity,
                live_process,
                live_session,
            )| {
                let profile_ref = profile_ref
                    .parse::<ProfileId>()
                    .map_err(|_| StoreError::IntegrityCheckFailed)?;
                let provider = parse_provider(&provider)?;
                if profile_ref.provider() != provider {
                    return Err(StoreError::IntegrityCheckFailed);
                }
                Ok(RecoveryBlocker {
                    lease_id: LeaseId::parse(lease_id)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    status: parse_status(&status)?,
                    profile_ref,
                    provider,
                    row_version: u64::try_from(row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    recovery_state: parse_recovery_state(&recovery_state)?,
                    quarantined,
                    live_evidence: RecoveryLiveEvidence {
                        capacity: live_capacity,
                        process: live_process,
                        session: live_session,
                    },
                })
            },
        )
        .collect()
}

fn parse_provider(value: &str) -> Result<Provider, StoreError> {
    match value {
        "claude" => Ok(Provider::Claude),
        "codex" => Ok(Provider::Codex),
        _ => Err(StoreError::IntegrityCheckFailed),
    }
}

fn require_recovery_candidate(
    transaction: &rusqlite::Transaction<'_>,
    loaded: &load::LoadedLease,
    lease_id: &LeaseId,
    expected_row_version: u64,
    generation: crate::automation::lease::ServiceClockGeneration,
) -> Result<(), StoreError> {
    if loaded.origin_generation.get() >= generation.get() {
        return Err(StoreError::InvalidTransition);
    }
    if expected_row_version == 0 || loaded.row_version != expected_row_version {
        return Err(StoreError::ConcurrentMutation);
    }
    if !matches!(loaded.recovery_state, RecoveryState::None) || loaded.quarantined {
        return Err(StoreError::RecoveryRequired);
    }
    let (live_process, live_session): (bool, bool) = transaction
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM lease_processes
                WHERE lease_id = ?1 AND state <> 'EXITED'),
                EXISTS(SELECT 1 FROM lease_sessions
                WHERE lease_id = ?1 AND state <> 'CLOSED')",
            [lease_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if live_process || live_session {
        Err(StoreError::RecoveryRequired)
    } else {
        Ok(())
    }
}

fn persist_recovery_transition(
    transaction: &rusqlite::Transaction<'_>,
    loaded: &load::LoadedLease,
    now: &UtcTimestamp,
    generation: crate::automation::lease::ServiceClockGeneration,
) -> Result<u64, StoreError> {
    loaded
        .lease
        .identity_response()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    persist::persist(
        transaction,
        loaded,
        &loaded.lease.snapshot(),
        now,
        AuditActor::Service,
        generation,
    )
}

fn bump_row_version(
    transaction: &rusqlite::Transaction<'_>,
    lease_id: &LeaseId,
    expected_row_version: u64,
) -> Result<u64, StoreError> {
    let next = expected_row_version
        .checked_add(1)
        .ok_or(StoreError::ConcurrentMutation)?;
    let changed = transaction
        .execute(
            "UPDATE leases SET row_version = ?1
             WHERE lease_id = ?2 AND row_version = ?3",
            rusqlite::params![
                i64::try_from(next).map_err(|_| StoreError::IntegrityCheckFailed)?,
                lease_id.as_str(),
                i64::try_from(expected_row_version)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
            ],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if changed == 1 {
        Ok(next)
    } else {
        Err(StoreError::ConcurrentMutation)
    }
}

#[cfg(target_os = "linux")]
fn insert_prior_launch_session_revision(
    transaction: &rusqlite::Transaction<'_>,
    session_id: &str,
    row_version: i64,
) -> Result<(), StoreError> {
    let inserted = transaction
        .execute(
            "INSERT INTO lease_session_revisions (
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             ) SELECT session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             FROM lease_sessions
             WHERE session_id = ?1 AND row_version = ?2 AND state = 'CLOSED'
               AND closed_disposition = 'RECOVERY'",
            rusqlite::params![session_id, row_version],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

#[cfg(target_os = "linux")]
fn insert_prior_launch_process_revision(
    transaction: &rusqlite::Transaction<'_>,
    process_id: &str,
    row_version: i64,
    session_row_version: i64,
) -> Result<(), StoreError> {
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
             ) SELECT process_id, lease_id, service_generation, state, process_id_number,
                execution_handle, worker_identity, observed_fencing_generation,
                launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
                started_at_utc, started_at_seconds, started_at_nanos,
                stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code,
                record_format_version, execution_request_id, execution_request_digest,
                session_id, ?2, session_action, row_version,
                harness_digest, config_digest, protocol_digest, protocol_version,
                process_boot_identity, process_start_ticks, executable_digest,
                executable_device, executable_inode, cgroup_digest,
                heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                heartbeat_monotonic_nanos, heartbeat_service_generation,
                exit_class, recovery_disposition
             FROM lease_processes
             WHERE process_id = ?1 AND row_version = ?3 AND state = 'EXITED'
               AND exit_class = 'NEVER_STARTED'
               AND recovery_disposition = 'VERIFIED_ABSENT'",
            rusqlite::params![process_id, session_row_version, row_version],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

fn insert_quarantined_session_revision(
    transaction: &rusqlite::Transaction<'_>,
    session_id: &str,
    row_version: i64,
) -> Result<(), StoreError> {
    let inserted = transaction
        .execute(
            "INSERT INTO lease_session_revisions (
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             ) SELECT session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             FROM lease_sessions
             WHERE session_id = ?1 AND row_version = ?2 AND state = 'QUARANTINED'",
            rusqlite::params![session_id, row_version],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

fn insert_quarantined_process_revision(
    transaction: &rusqlite::Transaction<'_>,
    process_id: &str,
    row_version: i64,
    session_row_version: i64,
) -> Result<(), StoreError> {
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
             ) SELECT process_id, lease_id, service_generation, state, process_id_number,
                execution_handle, worker_identity, observed_fencing_generation,
                launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
                started_at_utc, started_at_seconds, started_at_nanos,
                stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code,
                record_format_version, execution_request_id, execution_request_digest,
                session_id, ?2, session_action, row_version,
                harness_digest, config_digest, protocol_digest, protocol_version,
                process_boot_identity, process_start_ticks, executable_digest,
                executable_device, executable_inode, cgroup_digest,
                heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                heartbeat_monotonic_nanos, heartbeat_service_generation,
                exit_class, recovery_disposition
             FROM lease_processes
             WHERE process_id = ?1 AND row_version = ?3 AND state = 'QUARANTINED'",
            rusqlite::params![process_id, session_row_version, row_version],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

fn insert_quarantine_audit(
    transaction: &rusqlite::Transaction<'_>,
    audit_id: &str,
    lease_id: &LeaseId,
    sequence: u64,
    generation: crate::automation::lease::ServiceClockGeneration,
    observed: &StoredTimestamp<'_>,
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
             ) SELECT ?1, l.lease_id, ?2, ?3, 'lease.recovery-required',
                'failed', l.status, l.recovery_state, l.quarantined,
                ?4, ?5, ?6, 'service', r.client_request_id, l.tenant_id,
                l.work_order_id, l.work_order_digest, l.run_id, l.attempt_id,
                l.role, l.provider, l.profile_uid, l.profile_ref, l.repository_id,
                l.workspace_id, l.environment, l.authenticated_caller,
                l.host_identity, l.fencing_generation, l.effective_policy_digest,
                l.refusal_code, l.reason_code
             FROM leases l
             JOIN lease_requests r ON r.request_record_id = l.request_record_id
             WHERE l.lease_id = ?7 AND l.recovery_state = 'REQUIRED'
               AND l.quarantined = 1",
            rusqlite::params![
                audit_id,
                i64::try_from(sequence).map_err(|_| StoreError::IntegrityCheckFailed)?,
                i64::try_from(generation.get()).map_err(|_| StoreError::IntegrityCheckFailed)?,
                observed.wire,
                observed.seconds,
                observed.nanos,
                lease_id.as_str(),
            ],
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

// This `map_err` adapter owns and immediately redacts the domain error.
#[allow(clippy::needless_pass_by_value)]
fn domain_integrity(error: LeaseDomainError) -> StoreError {
    match error {
        LeaseDomainError::LeaseNotActive
        | LeaseDomainError::InvalidTransition { .. }
        | LeaseDomainError::TerminalImmutable(_) => StoreError::InvalidTransition,
        _ => StoreError::IntegrityCheckFailed,
    }
}
