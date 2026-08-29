use super::super::StoreError;
use super::{
    ExitClass, Process, ProcessBirthEvidence, ProcessState, RawProcess, RecoveryDisposition,
    validate_birth_evidence_against_generation, validate_birth_evidence_for_state,
    validate_process_heartbeat, validate_process_state_semantics,
};
use crate::automation::contracts::UtcTimestamp;
use rusqlite::{OptionalExtension, Transaction};

pub(super) fn validate(transaction: &Transaction<'_>, current: &Process) -> Result<(), StoreError> {
    let process_id = &current.id;
    let raw_revisions = query_revisions(transaction, process_id)?;

    let revisions_count =
        u64::try_from(raw_revisions.len()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    if revisions_count == 0 || revisions_count != current.row_version {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let mut parsed_revisions = Vec::new();
    for (i, raw_revision) in raw_revisions.into_iter().enumerate() {
        let RawRevision {
            raw,
            session_row_version,
        } = raw_revision;
        let expected_row_version =
            u64::try_from(i + 1).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let row_version = raw
            .row_version
            .ok_or(StoreError::IntegrityCheckFailed)
            .and_then(|rv| u64::try_from(rv).map_err(|_| StoreError::IntegrityCheckFailed))
            .and_then(|rv| {
                if rv > 0 {
                    Ok(rv)
                } else {
                    Err(StoreError::IntegrityCheckFailed)
                }
            })?;
        if row_version != expected_row_version {
            return Err(StoreError::IntegrityCheckFailed);
        }
        if raw.record_format_version != 2 {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let parsed = raw.validate()?;
        let session_row = u64::try_from(session_row_version)
            .ok()
            .filter(|v| *v > 0)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        validate_birth_evidence_for_state(&parsed)?;
        validate_process_state_semantics(&parsed)?;
        validate_process_heartbeat(&parsed)?;
        validate_birth_evidence_against_generation(transaction, &parsed)?;

        parsed_revisions.push((parsed, session_row));
    }

    validate_first_revision(&parsed_revisions[0].0)?;
    validate_no_successor_after_exited(&parsed_revisions)?;
    validate_window_transitions(&parsed_revisions)?;
    validate_immutable_fields(current, &parsed_revisions)?;
    validate_set_once_evidence(&parsed_revisions)?;
    validate_session_row_versions(&parsed_revisions)?;
    validate_session_references(transaction, &parsed_revisions)?;
    validate_latest_matches_current(transaction, current, &parsed_revisions)?;

    Ok(())
}

fn query_revisions(
    transaction: &Transaction<'_>,
    process_id: &str,
) -> Result<Vec<RawRevision>, StoreError> {
    let mut statement = transaction
        .prepare(
            "SELECT
                process_id, lease_id, service_generation, state, process_id_number,
                NULL, execution_handle, worker_identity, observed_fencing_generation,
                launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
                started_at_utc, started_at_seconds, started_at_nanos,
                stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code,
                record_format_version, execution_request_id, execution_request_digest,
                session_id, session_action, row_version, harness_digest, config_digest,
                protocol_digest, protocol_version, process_boot_identity, process_start_ticks,
                executable_digest, executable_device, executable_inode, cgroup_digest,
                heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                heartbeat_monotonic_nanos, heartbeat_service_generation, exit_class,
                recovery_disposition, session_row_version
             FROM lease_process_revisions WHERE process_id = ?1 ORDER BY row_version",
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let revisions = statement
        .query_map([process_id], |row| {
            Ok(RawRevision {
                raw: RawProcess::from_row(row)?,
                session_row_version: row.get(45)?,
            })
        })
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    Ok(revisions)
}

struct RawRevision {
    raw: RawProcess,
    session_row_version: i64,
}

impl std::ops::Deref for RawRevision {
    type Target = RawProcess;
    fn deref(&self) -> &Self::Target {
        &self.raw
    }
}

fn validate_first_revision(first: &Process) -> Result<(), StoreError> {
    if first.state != ProcessState::LaunchIntent {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if first.birth_evidence.is_some() {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if first.heartbeat.is_some() {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if first.started_at.is_some() || first.stop_requested_at.is_some() || first.ended_at.is_some() {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if first.exit_code.is_some() || first.exit_class.is_some() {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if first.recovery_disposition != RecoveryDisposition::None {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}

fn validate_no_successor_after_exited(revisions: &[(Process, u64)]) -> Result<(), StoreError> {
    for i in 0..revisions.len() {
        if revisions[i].0.state == ProcessState::Exited && i + 1 < revisions.len() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }
    Ok(())
}

fn validate_window_transitions(revisions: &[(Process, u64)]) -> Result<(), StoreError> {
    for i in 1..revisions.len() {
        let prev = &revisions[i - 1].0;
        let curr = &revisions[i].0;

        validate_state_transition(prev.state, curr.state)?;

        if curr.fencing.get() < prev.fencing.get() {
            return Err(StoreError::IntegrityCheckFailed);
        }
        if curr.fencing.get() != prev.fencing.get()
            && !(prev.state == ProcessState::Running && curr.state == ProcessState::Running)
        {
            return Err(StoreError::IntegrityCheckFailed);
        }

        validate_recovery_transition(
            prev.recovery_disposition,
            curr.recovery_disposition,
            curr.state,
        )?;
    }
    Ok(())
}

fn validate_immutable_fields(
    current: &Process,
    revisions: &[(Process, u64)],
) -> Result<(), StoreError> {
    for (parsed, _) in revisions {
        if parsed.id != current.id
            || parsed.lease_id != current.lease_id
            || parsed.service_generation != current.service_generation
            || parsed.execution_handle != current.execution_handle
            || parsed.worker_identity != current.worker_identity
            || parsed.launch_intent_at != current.launch_intent_at
            || parsed.execution_request_id != current.execution_request_id
            || parsed.execution_request_digest != current.execution_request_digest
            || parsed.session_id != current.session_id
            || parsed.session_action != current.session_action
            || parsed.harness_digest != current.harness_digest
            || parsed.config_digest != current.config_digest
            || parsed.protocol_digest != current.protocol_digest
            || parsed.protocol_version != current.protocol_version
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }
    Ok(())
}

fn validate_set_once_evidence(revisions: &[(Process, u64)]) -> Result<(), StoreError> {
    let mut last_birth: Option<&ProcessBirthEvidence> = None;
    let mut last_started_at: Option<&UtcTimestamp> = None;
    let mut last_stop_requested_at: Option<&UtcTimestamp> = None;
    let mut last_ended_at: Option<&UtcTimestamp> = None;
    let mut last_exit_code: Option<i64> = None;
    let mut last_exit_class: Option<ExitClass> = None;

    for (parsed, _) in revisions {
        if let Some(prev_birth) = last_birth {
            if let Some(ref curr_birth) = parsed.birth_evidence {
                if prev_birth != curr_birth {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            } else {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if let Some(ref birth) = parsed.birth_evidence {
            last_birth = Some(birth);
        }

        if let Some(prev) = last_started_at {
            if let Some(ref curr) = parsed.started_at {
                if prev != curr {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            } else {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if let Some(ref ts) = parsed.started_at {
            last_started_at = Some(ts);
        }

        if let Some(prev) = last_stop_requested_at {
            if let Some(ref curr) = parsed.stop_requested_at {
                if prev != curr {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            } else {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if let Some(ref ts) = parsed.stop_requested_at {
            last_stop_requested_at = Some(ts);
        }

        if let Some(prev) = last_ended_at {
            if let Some(ref curr) = parsed.ended_at {
                if prev != curr {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            } else {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if let Some(ref ts) = parsed.ended_at {
            last_ended_at = Some(ts);
        }

        if let Some(prev) = last_exit_code {
            if let Some(curr) = parsed.exit_code {
                if prev != curr {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            } else {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if parsed.exit_code.is_some() {
            last_exit_code = parsed.exit_code;
        }

        if let Some(prev) = last_exit_class {
            if let Some(curr) = parsed.exit_class {
                if prev != curr {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            } else {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if parsed.exit_class.is_some() {
            last_exit_class = parsed.exit_class;
        }
    }

    validate_heartbeat_monotonicity(revisions)?;
    Ok(())
}

fn validate_heartbeat_monotonicity(revisions: &[(Process, u64)]) -> Result<(), StoreError> {
    for i in 1..revisions.len() {
        let prev_hb = revisions[i - 1].0.heartbeat.as_ref();
        let curr_hb = revisions[i].0.heartbeat.as_ref();

        if let Some(p) = prev_hb {
            if let Some(c) = curr_hb {
                if c.monotonic_nanos < p.monotonic_nanos {
                    return Err(StoreError::IntegrityCheckFailed);
                }
                if c.service_generation.get() < p.service_generation.get() {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            } else {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
    }

    Ok(())
}

fn validate_session_row_versions(revisions: &[(Process, u64)]) -> Result<(), StoreError> {
    let mut last_session_row = 0u64;

    for (_, session_row) in revisions {
        if *session_row < last_session_row {
            return Err(StoreError::IntegrityCheckFailed);
        }
        last_session_row = *session_row;
    }

    Ok(())
}

fn validate_session_references(
    transaction: &Transaction<'_>,
    revisions: &[(Process, u64)],
) -> Result<(), StoreError> {
    for (parsed, session_row) in revisions {
        let session_row_i64 =
            i64::try_from(*session_row).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let service_gen_i64 = i64::try_from(parsed.service_generation.get())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let fence_i64 =
            i64::try_from(parsed.fencing.get()).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let lease_id_str = parsed.lease_id.to_string();

        let result = transaction
            .query_row(
                "SELECT 1 FROM lease_session_revisions
                 WHERE session_id = ?1 AND row_version = ?2
                    AND lease_id = ?3 AND service_generation = ?4
                    AND observed_fencing_generation = ?5",
                rusqlite::params![
                    &parsed.session_id,
                    session_row_i64,
                    &lease_id_str,
                    service_gen_i64,
                    fence_i64
                ],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        if result.is_none() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }

    Ok(())
}

fn validate_latest_matches_current(
    transaction: &Transaction<'_>,
    current: &Process,
    revisions: &[(Process, u64)],
) -> Result<(), StoreError> {
    let (latest, session_row) = &revisions[revisions.len() - 1];

    if latest != current {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let current_session_row =
        query_current_lease_sessions_row_version(transaction, &current.session_id)?;

    match current.state {
        ProcessState::Exited => {
            if *session_row > current_session_row {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        _ => {
            if *session_row != current_session_row {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
    }

    Ok(())
}

fn query_current_lease_sessions_row_version(
    transaction: &Transaction<'_>,
    session_id: &str,
) -> Result<u64, StoreError> {
    let row_version: i64 = transaction
        .query_row(
            "SELECT row_version FROM lease_sessions WHERE session_id = ?1",
            [session_id],
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    u64::try_from(row_version)
        .ok()
        .filter(|v| *v > 0)
        .ok_or(StoreError::IntegrityCheckFailed)
}

fn validate_state_transition(from: ProcessState, to: ProcessState) -> Result<(), StoreError> {
    let valid = match from {
        ProcessState::LaunchIntent => matches!(
            to,
            ProcessState::LaunchIntent
                | ProcessState::Starting
                | ProcessState::Exited
                | ProcessState::Quarantined
                | ProcessState::RecoveryRequired
        ),
        ProcessState::Starting => matches!(
            to,
            ProcessState::Starting
                | ProcessState::Running
                | ProcessState::Stopping
                | ProcessState::Exited
                | ProcessState::Quarantined
                | ProcessState::RecoveryRequired
        ),
        ProcessState::Running => matches!(
            to,
            ProcessState::Running
                | ProcessState::Stopping
                | ProcessState::Exited
                | ProcessState::Quarantined
                | ProcessState::RecoveryRequired
        ),
        ProcessState::Stopping | ProcessState::Quarantined | ProcessState::RecoveryRequired => {
            matches!(
                to,
                ProcessState::Stopping
                    | ProcessState::Exited
                    | ProcessState::Quarantined
                    | ProcessState::RecoveryRequired
            )
        }
        ProcessState::Exited => false,
    };
    if valid {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

fn validate_recovery_transition(
    from: RecoveryDisposition,
    to: RecoveryDisposition,
    new_state: ProcessState,
) -> Result<(), StoreError> {
    if from == to {
        return Ok(());
    }

    if from == RecoveryDisposition::VerifiedLive
        && to == RecoveryDisposition::VerifiedAbsent
        && new_state != ProcessState::Exited
    {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let valid = match from {
        RecoveryDisposition::None => matches!(
            to,
            RecoveryDisposition::VerifiedLive
                | RecoveryDisposition::VerifiedAbsent
                | RecoveryDisposition::VerifiedTerminated
                | RecoveryDisposition::Unverifiable
        ),
        RecoveryDisposition::Unverifiable => matches!(
            to,
            RecoveryDisposition::VerifiedLive
                | RecoveryDisposition::VerifiedAbsent
                | RecoveryDisposition::VerifiedTerminated
        ),
        RecoveryDisposition::VerifiedLive => {
            matches!(
                to,
                RecoveryDisposition::VerifiedTerminated | RecoveryDisposition::VerifiedAbsent
            )
        }
        RecoveryDisposition::VerifiedAbsent => {
            matches!(to, RecoveryDisposition::VerifiedTerminated)
        }
        RecoveryDisposition::VerifiedTerminated => {
            matches!(to, RecoveryDisposition::VerifiedAbsent)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}
