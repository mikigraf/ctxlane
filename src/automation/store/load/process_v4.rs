use super::super::StoreError;
use rusqlite::Transaction;

#[path = "process_v4/session.rs"]
mod session;

#[path = "process_v4/process.rs"]
mod process;

#[path = "process_v4/events.rs"]
mod events;

#[path = "process_v4/recovery_proofs.rs"]
mod recovery_proofs;

/// Validates v4-specific lease session, process, and event detail semantic constraints.
///
/// For `lease_sessions`: This validation validates every current `lease_sessions` row
/// and its full `lease_session_revisions` chain. The validation ensures session
/// integrity and immutability within the v4 data model.
///
/// For `lease_processes`: This validation validates every current `lease_processes` row.
/// For `record_format_version=1` (legacy): Verifies that the process has zero revisions
/// (it was migrated, not created in v4). For `record_format_version=2` (v4-native):
/// Semantically validates the current row and replays the complete `lease_process_revisions`
/// chain to verify all state transitions and invariants.
///
/// For `process_event_details`: This validation validates every detail row and its binding
/// to `audit_events`. Format1 details must have null `session`/`execution_request`/`version` fields
/// and reference a format1 `lease_process`. Format2 details must have all fields nonnull,
/// match a format2 `lease_process`, and validate exact snapshot identity through revisions.
/// For leases with format2 processes, every process audit event must have exactly one detail.
pub(super) fn validate(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let user_version: i64 = transaction
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if user_version < 4 {
        return Ok(());
    }

    session::validate(transaction)?;
    process::validate(transaction)?;
    events::validate(transaction)?;
    recovery_proofs::validate(transaction)
}
