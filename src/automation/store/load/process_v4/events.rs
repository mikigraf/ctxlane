use super::super::super::StoreError;
use rusqlite::{OptionalExtension, Transaction};

pub(super) fn validate(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    validate_all_event_details(transaction)?;
    validate_format2_detail_completeness(transaction)?;
    Ok(())
}

fn validate_all_event_details(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    // Detect orphan rows: get total count of process_event_details
    let total_count = transaction
        .query_row("SELECT COUNT(*) FROM process_event_details", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let mut statement = transaction
        .prepare(
            "SELECT ped.audit_event_id, ped.lease_id, ped.process_id, ped.record_format_version,
                    ped.session_id, ped.execution_request_id, ped.process_row_version, ped.session_row_version,
                    ped.exit_class, ae.event_type
             FROM process_event_details ped
             INNER JOIN audit_events ae ON ae.audit_event_id = ped.audit_event_id
             ORDER BY ped.audit_event_id",
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let details = statement
        .query_map([], |row| {
            Ok(RawEventDetail {
                audit_event_id: row.get(0)?,
                lease_id: row.get(1)?,
                process_id: row.get(2)?,
                record_format_version: row.get(3)?,
                session_id: row.get(4)?,
                execution_request_id: row.get(5)?,
                process_row_version: row.get(6)?,
                session_row_version: row.get(7)?,
                exit_class: row.get(8)?,
                event_type: row.get(9)?,
            })
        })
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);

    // Validate all process_event_details have corresponding audit_events
    let joined_count =
        i64::try_from(details.len()).map_err(|_| StoreError::IntegrityCheckFailed)?;
    if joined_count != total_count {
        return Err(StoreError::IntegrityCheckFailed);
    }

    for detail in details {
        validate_event_detail(transaction, &detail)?;
    }
    Ok(())
}

fn validate_event_detail(
    transaction: &Transaction<'_>,
    detail: &RawEventDetail,
) -> Result<(), StoreError> {
    let audit_lease_id = transaction
        .query_row(
            "SELECT lease_id FROM audit_events WHERE audit_event_id = ?1",
            [&detail.audit_event_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;

    if audit_lease_id != detail.lease_id {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if !matches!(
        detail.event_type.as_str(),
        "process.launch-intent" | "process.started" | "process.exited"
    ) {
        return Err(StoreError::IntegrityCheckFailed);
    }

    match detail.record_format_version {
        1 => validate_format1_detail(transaction, detail)?,
        2 => validate_format2_detail(transaction, detail)?,
        _ => return Err(StoreError::IntegrityCheckFailed),
    }

    Ok(())
}

fn validate_format1_detail(
    transaction: &Transaction<'_>,
    detail: &RawEventDetail,
) -> Result<(), StoreError> {
    if detail.session_id.is_some()
        || detail.execution_request_id.is_some()
        || detail.process_row_version.is_some()
        || detail.session_row_version.is_some()
    {
        return Err(StoreError::IntegrityCheckFailed);
    }

    match detail.event_type.as_str() {
        "process.launch-intent" | "process.started" => {
            if detail.exit_class.is_some() {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        "process.exited" => {
            let exit_class = detail
                .exit_class
                .as_ref()
                .ok_or(StoreError::IntegrityCheckFailed)?;
            if !matches!(
                exit_class.as_str(),
                "NEVER_STARTED"
                    | "LAUNCH_FAILED"
                    | "GRACEFUL"
                    | "TERMINATED"
                    | "KILLED"
                    | "LOST"
                    | "WORKER_FAILED"
            ) {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        _ => return Err(StoreError::IntegrityCheckFailed),
    }

    let process_exists = transaction
        .query_row(
            "SELECT 1 FROM lease_processes WHERE process_id = ?1 AND lease_id = ?2 AND record_format_version = 1",
            [&detail.process_id, &detail.lease_id],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .is_some();

    if !process_exists {
        return Err(StoreError::IntegrityCheckFailed);
    }

    Ok(())
}

fn validate_format2_detail(
    transaction: &Transaction<'_>,
    detail: &RawEventDetail,
) -> Result<(), StoreError> {
    let session_id = detail
        .session_id
        .as_ref()
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let execution_request_id = detail
        .execution_request_id
        .as_ref()
        .ok_or(StoreError::IntegrityCheckFailed)?;

    let process_row_version = detail
        .process_row_version
        .ok_or(StoreError::IntegrityCheckFailed)?;
    if process_row_version <= 0 {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let session_row_version = detail
        .session_row_version
        .ok_or(StoreError::IntegrityCheckFailed)?;
    if session_row_version <= 0 {
        return Err(StoreError::IntegrityCheckFailed);
    }

    // Validate exit_class vocabulary if present
    if let Some(exit_class) = &detail.exit_class
        && !matches!(
            exit_class.as_str(),
            "NEVER_STARTED"
                | "LAUNCH_FAILED"
                | "GRACEFUL"
                | "TERMINATED"
                | "KILLED"
                | "LOST"
                | "WORKER_FAILED"
        )
    {
        return Err(StoreError::IntegrityCheckFailed);
    }

    // Current lease_processes identity matches format2 and request
    let process_exists = transaction
        .query_row(
            "SELECT 1 FROM lease_processes WHERE process_id = ?1 AND lease_id = ?2 AND record_format_version = 2
             AND session_id = ?3 AND execution_request_id = ?4",
            [&detail.process_id, &detail.lease_id, session_id, execution_request_id],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .is_some();

    if !process_exists {
        return Err(StoreError::IntegrityCheckFailed);
    }

    // Exact joined snapshot proof: lease_process_revisions + lease_session_revisions + audit_events
    // with timestamp bindings validating each audit event matches its process revision timestamp tuple
    let snapshot_valid = transaction
        .query_row(
            "SELECT 1 FROM lease_process_revisions pr
             INNER JOIN lease_session_revisions sr ON sr.session_id = pr.session_id
                 AND sr.row_version = pr.session_row_version
                 AND sr.lease_id = pr.lease_id
                 AND sr.observed_fencing_generation = pr.observed_fencing_generation
                 AND sr.service_generation = pr.service_generation
             INNER JOIN audit_events ae ON ae.lease_id = pr.lease_id
                 AND ae.audit_event_id = ?7
                 AND ae.fencing_generation = pr.observed_fencing_generation
             WHERE pr.process_id = ?1 AND pr.row_version = ?2
                 AND pr.lease_id = ?3 AND pr.session_id = ?4 AND pr.execution_request_id = ?5
                 AND pr.session_row_version = ?6
                 AND (
                     (pr.state = 'LAUNCH_INTENT' AND ae.event_type = 'process.launch-intent' AND pr.exit_class IS NULL AND ?8 IS NULL
                      AND ae.event_at_utc = pr.launch_intent_at_utc
                      AND ae.event_at_seconds = pr.launch_intent_at_seconds
                      AND ae.event_at_nanos = pr.launch_intent_at_nanos)
                     OR (pr.state = 'RUNNING' AND ae.event_type = 'process.started' AND pr.exit_class IS NULL AND ?8 IS NULL
                      AND ae.event_at_utc = pr.started_at_utc
                      AND ae.event_at_seconds = pr.started_at_seconds
                      AND ae.event_at_nanos = pr.started_at_nanos)
                     OR (pr.state = 'EXITED' AND ae.event_type = 'process.exited' AND pr.exit_class IS NOT NULL AND pr.exit_class = ?8
                      AND ae.event_at_utc = pr.ended_at_utc
                      AND ae.event_at_seconds = pr.ended_at_seconds
                      AND ae.event_at_nanos = pr.ended_at_nanos)
                 )",
            rusqlite::params![
                &detail.process_id,
                process_row_version,
                &detail.lease_id,
                session_id,
                execution_request_id,
                session_row_version,
                &detail.audit_event_id,
                &detail.exit_class
            ],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .is_some();

    if !snapshot_valid {
        return Err(StoreError::IntegrityCheckFailed);
    }

    Ok(())
}

fn validate_format2_detail_completeness(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare("SELECT DISTINCT lease_id FROM lease_processes WHERE record_format_version = 2")
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let format2_leases = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);

    for lease_id in format2_leases {
        validate_lease_process_event_completeness(transaction, &lease_id)?;
    }
    Ok(())
}

fn validate_lease_process_event_completeness(
    transaction: &Transaction<'_>,
    lease_id: &str,
) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare(
            "SELECT ae.audit_event_id FROM audit_events ae
             WHERE ae.lease_id = ?1
                 AND ae.event_type IN ('process.launch-intent', 'process.started', 'process.exited')",
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let event_ids = statement
        .query_map([lease_id], |row| row.get::<_, String>(0))
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);

    for event_id in event_ids {
        let detail_exists = transaction
            .query_row(
                "SELECT 1 FROM process_event_details WHERE audit_event_id = ?1",
                [&event_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?
            .is_some();

        if !detail_exists {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }
    Ok(())
}

struct RawEventDetail {
    audit_event_id: String,
    lease_id: String,
    process_id: String,
    record_format_version: i64,
    session_id: Option<String>,
    execution_request_id: Option<String>,
    process_row_version: Option<i64>,
    session_row_version: Option<i64>,
    exit_class: Option<String>,
    event_type: String,
}
