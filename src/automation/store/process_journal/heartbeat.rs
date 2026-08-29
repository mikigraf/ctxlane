use rusqlite::{OptionalExtension, TransactionBehavior, named_params};

use crate::automation::{
    contracts::{LeaseId, LeaseStatus},
    lease::ClockSample,
};

use super::super::{
    StoreError, load, load_parse,
    process_journal_types::{HarnessHeartbeatEvidence, HeartbeatOutcome, RunningExecution},
};

type ProcessProjection = (
    i64,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<i64>,
);

impl super::super::ReadyStore {
    pub(in crate::automation::store) fn record_heartbeat(
        &mut self,
        running: &mut RunningExecution,
        evidence: &HarnessHeartbeatEvidence,
        now: &ClockSample,
    ) -> Result<HeartbeatOutcome, StoreError> {
        if !running.is_available() {
            return Err(StoreError::InvalidTransition);
        }

        if now.service_generation() != self.core.service_generation {
            return Err(StoreError::InvalidRequest);
        }

        if evidence.observed_fencing_generation() != running.observed_fencing_generation() {
            return Err(StoreError::ConcurrentMutation);
        }

        let current_process_row_version = running.process_row_version();
        let new_version_u64 = current_process_row_version
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let expected_proc_row_version = i64::try_from(current_process_row_version)
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let new_row_version =
            i64::try_from(new_version_u64).map_err(|_| StoreError::IntegrityCheckFailed)?;

        let lease_id_str = running.lease().to_string();
        let lease_id_parsed: LeaseId = lease_id_str
            .as_str()
            .parse()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let session_id = running.session().to_string();
        let process_id = running.process().to_string();
        let execution_request_id = running.execution_request().to_string();
        let committed_lease_row_version = running.committed_lease_row_version();
        let session_row_version = running.session_row_version();

        let heartbeat_wall = super::super::records::StoredTimestamp::from_utc(now.wall())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let heartbeat_monotonic_nanos = now.monotonic().as_nanoseconds();
        let heartbeat_monotonic_bytes = heartbeat_monotonic_nanos.to_be_bytes().to_vec();

        let lease_gen = i64::try_from(self.core.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let evidence_fencing_i64 = i64::try_from(evidence.observed_fencing_generation().get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let first = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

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

        if !matches!(
            loaded.lease.status(),
            LeaseStatus::Active | LeaseStatus::Renewing
        ) {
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

        let boot_identity_row: Option<String> = first
            .query_row(
                "SELECT boot_identity FROM service_generations
                 WHERE service_generation = :lease_gen AND start_outcome = 'READY'",
                named_params! {
                    ":lease_gen": lease_gen,
                },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some(boot_identity_str) = boot_identity_row else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
        };

        if boot_identity_str != self.core.boot_identity.canonical() {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::InvalidBootIdentity);
        }

        let session_check: Option<(i64, String)> = first
            .query_row(
                "SELECT row_version, session_binding_digest FROM lease_sessions
                 WHERE session_id = :session_id AND lease_id = :lease_id
                 AND service_generation = :service_generation AND state = 'OPEN'
                 AND reconnect_permitted = 0
                 AND observed_fencing_generation = :fencing_generation",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":service_generation": lease_gen,
                    ":fencing_generation": evidence_fencing_i64,
                },
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some((sess_row_version, stored_session_digest)) = session_check else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

        if sess_row_version
            != i64::try_from(session_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?
        {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        if stored_session_digest != evidence.session_binding_digest().to_string() {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        }

        let proc_row: Option<ProcessProjection> = first
            .query_row(
                "SELECT row_version, heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                        heartbeat_monotonic_nanos, heartbeat_service_generation
                 FROM lease_processes
                 WHERE process_id = :process_id AND lease_id = :lease_id
                 AND session_id = :session_id AND execution_request_id = :execution_request_id
                 AND record_format_version = 2 AND service_generation = :service_generation
                 AND state = 'RUNNING' AND session_action = 'CREATE'
                 AND recovery_disposition = 'NONE'
                 AND observed_fencing_generation = :fencing_generation
                 AND process_id_number IS NOT NULL AND process_boot_identity IS NOT NULL
                 AND process_start_ticks IS NOT NULL AND executable_digest IS NOT NULL
                 AND executable_device IS NOT NULL AND executable_inode IS NOT NULL
                 AND cgroup_digest IS NOT NULL AND worker_identity IS NOT NULL
                 AND started_at_utc IS NOT NULL AND started_at_seconds IS NOT NULL
                 AND started_at_nanos IS NOT NULL
                 AND stop_requested_at_utc IS NULL AND stop_requested_at_seconds IS NULL
                 AND stop_requested_at_nanos IS NULL
                 AND ended_at_utc IS NULL AND ended_at_seconds IS NULL AND ended_at_nanos IS NULL
                 AND exit_code IS NULL AND exit_class IS NULL",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                    ":service_generation": lease_gen,
                    ":fencing_generation": evidence_fencing_i64,
                },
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
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some((
            proc_row_version,
            stored_hb_utc,
            stored_hb_secs,
            stored_hb_nanos,
            stored_hb_mono,
            stored_generation,
        )) = proc_row
        else {
            first
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::ConcurrentMutation);
        };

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

        let expected_hb_tuple = (
            Some(heartbeat_wall.wire.to_string()),
            Some(heartbeat_wall.seconds),
            Some(heartbeat_wall.nanos),
            Some(heartbeat_monotonic_bytes.clone()),
            Some(lease_gen),
        );
        let projection_matches = |db_utc: &Option<String>,
                                  db_secs: &Option<i64>,
                                  db_nanos: &Option<i64>,
                                  db_mono: &Option<Vec<u8>>,
                                  db_gen: &Option<i64>|
         -> bool {
            (db_utc, db_secs, db_nanos, db_mono, db_gen)
                == (
                    &expected_hb_tuple.0,
                    &expected_hb_tuple.1,
                    &expected_hb_tuple.2,
                    &expected_hb_tuple.3,
                    &expected_hb_tuple.4,
                )
        };

        if proc_row_version == expected_proc_row_version {
            if projection_matches(
                &stored_hb_utc,
                &stored_hb_secs,
                &stored_hb_nanos,
                &stored_hb_mono,
                &stored_generation,
            ) {
                return Ok(HeartbeatOutcome::AlreadyRecorded {
                    process_row_version: current_process_row_version,
                });
            }
        } else if proc_row_version == expected_proc_row_version + 1 {
            if projection_matches(
                &stored_hb_utc,
                &stored_hb_secs,
                &stored_hb_nanos,
                &stored_hb_mono,
                &stored_generation,
            ) {
                running.advance_process_row_version(new_version_u64)?;
                return Ok(HeartbeatOutcome::AlreadyRecorded {
                    process_row_version: new_version_u64,
                });
            }
        } else {
            return Err(StoreError::ConcurrentMutation);
        }

        if heartbeat_monotonic_nanos
            <= stored_hb_mono
                .as_ref()
                .and_then(|b| {
                    if b.len() == 16 {
                        Some(u128::from_be_bytes(
                            <[u8; 16]>::try_from(b.as_slice()).ok()?,
                        ))
                    } else {
                        None
                    }
                })
                .unwrap_or(0)
        {
            return Err(StoreError::InvalidRequest);
        }

        let second = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        let Some(fresh) = load::lease_by_id(&second, lease_id_str.as_str())? else {
            return Err(StoreError::ConcurrentMutation);
        };

        if fresh.origin_generation != self.core.service_generation
            || !matches!(
                fresh.lease.status(),
                LeaseStatus::Active | LeaseStatus::Renewing
            )
            || !matches!(fresh.recovery_state, load_parse::RecoveryState::None)
            || fresh.quarantined
            || fresh.row_version != committed_lease_row_version
        {
            return Err(StoreError::ConcurrentMutation);
        }

        let boot_identity_fresh: Option<String> = second
            .query_row(
                "SELECT boot_identity FROM service_generations
                 WHERE service_generation = :lease_gen AND start_outcome = 'READY'",
                named_params! {
                    ":lease_gen": lease_gen,
                },
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some(boot_identity_fresh_str) = boot_identity_fresh else {
            return Err(StoreError::InvalidBootIdentity);
        };

        if boot_identity_fresh_str != self.core.boot_identity.canonical() {
            return Err(StoreError::InvalidBootIdentity);
        }

        let session_check_fresh: Option<(i64, String)> = second
            .query_row(
                "SELECT row_version, session_binding_digest FROM lease_sessions
                 WHERE session_id = :session_id AND lease_id = :lease_id
                 AND service_generation = :service_generation AND state = 'OPEN'
                 AND reconnect_permitted = 0
                 AND observed_fencing_generation = :fencing_generation",
                named_params! {
                    ":session_id": session_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":service_generation": lease_gen,
                    ":fencing_generation": evidence_fencing_i64,
                },
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let Some((sess_row_version_fresh, stored_session_digest_fresh)) = session_check_fresh
        else {
            return Err(StoreError::ConcurrentMutation);
        };

        if sess_row_version_fresh
            != i64::try_from(session_row_version).map_err(|_| StoreError::IntegrityCheckFailed)?
        {
            return Err(StoreError::ConcurrentMutation);
        }

        if stored_session_digest_fresh != evidence.session_binding_digest().to_string() {
            return Err(StoreError::ConcurrentMutation);
        }

        let process_update_rows = second
            .execute(
                "UPDATE lease_processes SET
                    heartbeat_at_utc = :heartbeat_at_utc,
                    heartbeat_at_seconds = :heartbeat_at_seconds,
                    heartbeat_at_nanos = :heartbeat_at_nanos,
                    heartbeat_monotonic_nanos = :heartbeat_monotonic_nanos,
                    heartbeat_service_generation = :heartbeat_service_generation,
                    row_version = :new_row_version
                 WHERE process_id = :process_id
                   AND lease_id = :lease_id
                   AND session_id = :session_id
                   AND execution_request_id = :execution_request_id
                   AND record_format_version = 2
                   AND service_generation = :service_generation
                   AND state = 'RUNNING'
                   AND row_version = :current_row_version
                   AND heartbeat_at_utc IS :stored_hb_utc
                   AND heartbeat_at_seconds IS :stored_hb_secs
                   AND heartbeat_at_nanos IS :stored_hb_nanos
                   AND heartbeat_monotonic_nanos IS :stored_hb_mono
                   AND heartbeat_service_generation IS :stored_generation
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
                   AND started_at_utc IS NOT NULL
                   AND started_at_seconds IS NOT NULL
                   AND started_at_nanos IS NOT NULL
                   AND stop_requested_at_utc IS NULL
                   AND stop_requested_at_seconds IS NULL
                   AND stop_requested_at_nanos IS NULL
                   AND ended_at_utc IS NULL
                   AND ended_at_seconds IS NULL
                   AND ended_at_nanos IS NULL
                   AND exit_code IS NULL
                   AND exit_class IS NULL",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                    ":service_generation": lease_gen,
                    ":current_row_version": expected_proc_row_version,
                    ":fencing_generation": evidence_fencing_i64,
                    ":heartbeat_at_utc": heartbeat_wall.wire,
                    ":heartbeat_at_seconds": heartbeat_wall.seconds,
                    ":heartbeat_at_nanos": heartbeat_wall.nanos,
                    ":heartbeat_monotonic_nanos": heartbeat_monotonic_bytes.as_slice(),
                    ":heartbeat_service_generation": lease_gen,
                    ":new_row_version": new_row_version,
                    ":stored_hb_utc": stored_hb_utc,
                    ":stored_hb_secs": stored_hb_secs,
                    ":stored_hb_nanos": stored_hb_nanos,
                    ":stored_hb_mono": stored_hb_mono,
                    ":stored_generation": stored_generation,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if process_update_rows != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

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
                   AND lp.row_version = :new_row_version
                   AND lp.state = 'RUNNING'",
                named_params! {
                    ":process_id": process_id.as_str(),
                    ":lease_id": lease_id_str.as_str(),
                    ":session_id": session_id.as_str(),
                    ":execution_request_id": execution_request_id.as_str(),
                    ":service_generation": lease_gen,
                    ":new_row_version": new_row_version,
                    ":session_row_version": i64::try_from(session_row_version)
                        .map_err(|_| StoreError::IntegrityCheckFailed)?,
                },
            )
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if rows_inserted != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        load::validate_all_leases(&second)?;

        second.commit().map_err(|_| {
            self.core.durability_uncertain = true;
            self.core
                .latch_profile_cleanup(fresh.snapshot.profile_uid().clone());
            running.mark_commit_uncertain();
            StoreError::DatabaseUnavailable
        })?;

        running.advance_process_row_version(new_version_u64)?;

        Ok(HeartbeatOutcome::Advanced {
            process_row_version: new_version_u64,
        })
    }
}
