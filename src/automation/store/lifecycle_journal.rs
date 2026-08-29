//! Store-private durable replay records for authenticated lease mutations.
//!
//! Reservations are durable before mutation; pending rows refuse recovery,
//! while committed rows replay the exact private response/error.

use crate::automation::contracts::{
    AutomationError, AutomationOperation, CallerSubject, ClientRequestId, ExecutionHandle,
    FencingGeneration, HostIdentity, IdentityLeaseResponse, LeaseId, LeaseReasonCode, LeaseStatus,
    Sha256Digest,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::records::StoredTimestamp;
use super::{StoreError, load, ownership};

/// The only lifecycle mutations that may be admitted by this journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LifecycleOperation {
    Renew,
    Revoke,
    Close,
}

impl LifecycleOperation {
    const fn wire_name(self) -> &'static str {
        match self {
            Self::Renew => "lease-renew",
            Self::Revoke => "lease-revoke",
            Self::Close => "lease-close",
        }
    }

    const fn automation_operation(self) -> AutomationOperation {
        match self {
            Self::Renew => AutomationOperation::LeaseRenew,
            Self::Revoke => AutomationOperation::LeaseRevoke,
            Self::Close => AutomationOperation::LeaseClose,
        }
    }

    fn from_wire(value: &str) -> Option<Self> {
        Some(match value {
            "lease-renew" => Self::Renew,
            "lease-revoke" => Self::Revoke,
            "lease-close" => Self::Close,
            _ => return None,
        })
    }
}

/// Opaque reservation token; row version and control binding stay store-private.
pub(crate) struct LifecycleOperationReservation {
    operation: LifecycleOperation,
    client_request_id: ClientRequestId,
    lease_id: LeaseId,
    caller: CallerSubject,
    host: HostIdentity,
    reason: Option<LeaseReasonCode>,
    expected_row_version: u64,
    binding: Option<LifecycleOperationBinding>,
}

/// Durable execution identity; public MCP callers never construct or receive it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LifecycleOperationBinding {
    execution_handle: ExecutionHandle,
    fencing_generation: FencingGeneration,
    effective_policy_digest: Sha256Digest,
}

impl LifecycleOperationBinding {
    pub(crate) fn from_response(response: &IdentityLeaseResponse) -> Result<Self, StoreError> {
        Ok(Self {
            execution_handle: response
                .execution_handle
                .clone()
                .ok_or(StoreError::InvalidTransition)?,
            fencing_generation: response
                .fencing_generation
                .ok_or(StoreError::InvalidTransition)?,
            effective_policy_digest: response
                .effective_policy_digest
                .ok_or(StoreError::InvalidTransition)?,
        })
    }
}

/// Committed replay receipt; service-facing projection is capability-free.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LifecycleOperationReceipt {
    response: IdentityLeaseResponse,
    error: Option<AutomationError>,
    replayed: bool,
}

impl LifecycleOperationReceipt {
    /// Return the complete private response for the authenticated channel.
    pub(crate) fn private_response(&self) -> &IdentityLeaseResponse {
        &self.response
    }

    pub(crate) fn lease_view(&self) -> Result<super::lifecycle_types::LeaseInspection, StoreError> {
        super::lifecycle_types::LeaseInspection::from_response(&self.response)
    }

    #[must_use]
    pub(crate) const fn error(&self) -> Option<&AutomationError> {
        self.error.as_ref()
    }

    #[must_use]
    pub(crate) const fn replayed(&self) -> bool {
        self.replayed
    }
}

/// Admission result for one operation key.
#[allow(clippy::large_enum_variant)]
pub(crate) enum LifecycleOperationAdmission {
    Fresh(LifecycleOperationReservation),
    Replay(Box<LifecycleOperationReceipt>),
}

impl super::ReadyStore {
    /// Probe an admitted operation before policy evaluation; exact retries
    /// replay, pending rows refuse recovery, and changed bindings conflict.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preflight_lifecycle_operation(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
    ) -> Result<Option<LifecycleOperationReceipt>, StoreError> {
        self.preflight_lifecycle_operation_inner(
            operation,
            client_request_id,
            lease_id,
            caller,
            host,
            reason,
            None,
        )
    }

    /// Private variant that checks durable execution binding before replay.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preflight_lifecycle_operation_bound(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
        binding: &LifecycleOperationBinding,
    ) -> Result<Option<LifecycleOperationReceipt>, StoreError> {
        self.preflight_lifecycle_operation_inner(
            operation,
            client_request_id,
            lease_id,
            caller,
            host,
            reason,
            Some(binding),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn preflight_lifecycle_operation_inner(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
        binding: Option<&LifecycleOperationBinding>,
    ) -> Result<Option<LifecycleOperationReceipt>, StoreError> {
        validate_reason(operation, reason)?;
        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if !ownership::caller_and_host_matches(&transaction, lease_id, caller, host)? {
            transaction
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::LeaseNotFound);
        }
        let result = match journal_row(&transaction, operation, client_request_id)? {
            None => None,
            Some(row) => {
                ensure_same_binding(&row, operation, lease_id, caller, host, reason)?;
                if let Some(binding) = binding {
                    ensure_durable_binding(&transaction, operation, client_request_id, binding)?;
                }
                Some(match row.state.as_str() {
                    "PENDING" => return Err(StoreError::RecoveryRequired),
                    "COMMITTED" => load_receipt(&row)?,
                    _ => return Err(StoreError::IntegrityCheckFailed),
                })
            }
        };
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(result)
    }

    /// Reserve under a global `(client_request_id, operation)` key.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve_lifecycle_operation(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
        reserved_at: &crate::automation::contracts::UtcTimestamp,
        retention_until: &crate::automation::contracts::UtcTimestamp,
    ) -> Result<LifecycleOperationAdmission, StoreError> {
        self.reserve_lifecycle_operation_inner(
            operation,
            client_request_id,
            lease_id,
            caller,
            host,
            reason,
            reserved_at,
            retention_until,
            None,
        )
    }

    /// Reserve while persisting the private execution binding.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve_lifecycle_operation_bound(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
        reserved_at: &crate::automation::contracts::UtcTimestamp,
        retention_until: &crate::automation::contracts::UtcTimestamp,
        binding: &LifecycleOperationBinding,
    ) -> Result<LifecycleOperationAdmission, StoreError> {
        self.reserve_lifecycle_operation_inner(
            operation,
            client_request_id,
            lease_id,
            caller,
            host,
            reason,
            reserved_at,
            retention_until,
            Some(binding),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_lifecycle_operation_inner(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
        reserved_at: &crate::automation::contracts::UtcTimestamp,
        retention_until: &crate::automation::contracts::UtcTimestamp,
        binding: Option<&LifecycleOperationBinding>,
    ) -> Result<LifecycleOperationAdmission, StoreError> {
        validate_reason(operation, reason)?;
        let reserved_at = StoredTimestamp::from_utc(reserved_at)?;
        let retention_until = StoredTimestamp::from_utc(retention_until)?;
        if retention_until.seconds < reserved_at.seconds
            || (retention_until.seconds == reserved_at.seconds
                && retention_until.nanos < reserved_at.nanos)
        {
            return Err(StoreError::InvalidRequest);
        }

        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        if !ownership::caller_and_host_matches(&transaction, lease_id, caller, host)? {
            transaction
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Err(StoreError::LeaseNotFound);
        }
        let loaded =
            load::lease_by_id(&transaction, lease_id.as_str())?.ok_or(StoreError::LeaseNotFound)?;
        let expected_row_version = loaded.row_version;

        let existing = journal_row(&transaction, operation, client_request_id)?;
        let result = if let Some(row) = existing {
            ensure_same_binding(&row, operation, lease_id, caller, host, reason)?;
            if let Some(binding) = binding {
                ensure_durable_binding(&transaction, operation, client_request_id, binding)?;
            }
            match row.state.as_str() {
                "PENDING" => return Err(StoreError::RecoveryRequired),
                "COMMITTED" => LifecycleOperationAdmission::Replay(Box::new(load_receipt(&row)?)),
                _ => return Err(StoreError::IntegrityCheckFailed),
            }
        } else {
            transaction
                .execute(
                    "INSERT INTO lifecycle_operation_journal (
                        client_request_id, operation, lease_id,
                        caller_subject, host_identity, reason, state,
                        expected_row_version, reserved_at_utc,
                        reserved_at_seconds, reserved_at_nanos,
                        retention_until_utc, retention_until_seconds,
                        retention_until_nanos
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'PENDING', ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        client_request_id.as_str(),
                        operation.wire_name(),
                        lease_id.as_str(),
                        caller.as_str(),
                        host.as_str(),
                        reason.map(reason_name),
                        i64::try_from(expected_row_version)
                            .map_err(|_| StoreError::InvalidRequest)?,
                        reserved_at.wire,
                        reserved_at.seconds,
                        reserved_at.nanos,
                        retention_until.wire,
                        retention_until.seconds,
                        retention_until.nanos,
                    ],
                )
                .map_err(|error| {
                    if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
                        StoreError::IdempotencyConflict
                    } else {
                        StoreError::DatabaseUnavailable
                    }
                })?;
            if let Some(binding) = binding {
                insert_durable_binding(&transaction, operation, client_request_id, binding)?;
            }
            LifecycleOperationAdmission::Fresh(LifecycleOperationReservation {
                operation,
                client_request_id: client_request_id.clone(),
                lease_id: lease_id.clone(),
                caller: caller.clone(),
                host: host.clone(),
                reason,
                expected_row_version,
                binding: binding.cloned(),
            })
        };
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(result)
    }

    /// Commit a reservation result; duplicate completion replays safely.
    pub(crate) fn complete_lifecycle_operation(
        &mut self,
        reservation: &LifecycleOperationReservation,
        response: &IdentityLeaseResponse,
        error: Option<&AutomationError>,
        committed_row_version: u64,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        response
            .validate()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        validate_bound_outcome(
            reservation.operation,
            reservation.binding.as_ref(),
            response,
            error,
        )?;
        if response.lease_id != reservation.lease_id
            || committed_row_version == 0
            || (reservation.operation == LifecycleOperation::Close
                && error.is_none()
                && response.reason_code != reservation.reason)
            || error.is_some_and(|value| {
                value.operation != reservation.operation.automation_operation()
                    || value.client_request_id.as_ref() != Some(&reservation.client_request_id)
                    || value
                        .lease_id
                        .as_ref()
                        .is_some_and(|lease_id| lease_id != &reservation.lease_id)
                    || value.validate().is_err()
            })
        {
            return Err(StoreError::InvalidRequest);
        }
        let response_json =
            serde_json::to_vec(response).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let error_json = error
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if response_json.len() > 65_536 || error_json.as_ref().is_some_and(|v| v.len() > 4_096) {
            return Err(StoreError::InvalidRequest);
        }

        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        let row = journal_row(
            &transaction,
            reservation.operation,
            &reservation.client_request_id,
        )?
        .ok_or(StoreError::LeaseNotFound)?;
        ensure_same_binding(
            &row,
            reservation.operation,
            &reservation.lease_id,
            &reservation.caller,
            &reservation.host,
            reservation.reason,
        )?;
        if let Some(binding) = &reservation.binding {
            ensure_durable_binding(
                &transaction,
                reservation.operation,
                &reservation.client_request_id,
                binding,
            )?;
        }
        let receipt = if row.state == "COMMITTED" {
            load_receipt(&row)?
        } else {
            let current = load::lease_by_id(&transaction, reservation.lease_id.as_str())?
                .ok_or(StoreError::LeaseNotFound)?;
            if current.row_version != committed_row_version {
                return Err(StoreError::ConcurrentMutation);
            }
            let current_response = current
                .lease
                .identity_response()
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
            if current_response != *response {
                return Err(StoreError::IntegrityCheckFailed);
            }
            let changed = transaction
                .execute(
                    "UPDATE lifecycle_operation_journal
                     SET state = 'COMMITTED', committed_row_version = ?1,
                         outcome_json = ?2, error_json = ?3
                     WHERE client_request_id = ?4 AND operation = ?5
                       AND state = 'PENDING' AND expected_row_version = ?6",
                    params![
                        i64::try_from(committed_row_version)
                            .map_err(|_| StoreError::InvalidRequest)?,
                        response_json,
                        error_json,
                        reservation.client_request_id.as_str(),
                        reservation.operation.wire_name(),
                        i64::try_from(reservation.expected_row_version)
                            .map_err(|_| StoreError::InvalidRequest)?,
                    ],
                )
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            if changed != 1 {
                return Err(StoreError::ConcurrentMutation);
            }
            LifecycleOperationReceipt {
                response: response.clone(),
                error: error.cloned(),
                replayed: false,
            }
        };
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(receipt)
    }
}

struct JournalRow {
    operation: LifecycleOperation,
    lease_id: String,
    caller: String,
    host: String,
    reason: Option<String>,
    state: String,
    committed_row_version: Option<u64>,
    outcome_json: Option<Vec<u8>>,
    error_json: Option<Vec<u8>>,
    binding: Option<LifecycleOperationBinding>,
}

fn journal_row(
    transaction: &Transaction<'_>,
    operation: LifecycleOperation,
    client_request_id: &ClientRequestId,
) -> Result<Option<JournalRow>, StoreError> {
    transaction
        .query_row(
            "SELECT j.operation, j.lease_id, j.caller_subject, j.host_identity, j.reason,
                    j.state, j.committed_row_version, j.outcome_json, j.error_json,
                    b.execution_handle, b.fencing_generation, b.effective_policy_digest
             FROM lifecycle_operation_journal j
             LEFT JOIN lifecycle_operation_binding b
               ON b.client_request_id = j.client_request_id
              AND b.operation = j.operation
             WHERE j.client_request_id = ?1 AND j.operation = ?2",
            params![client_request_id.as_str(), operation.wire_name()],
            |row| {
                let operation_name: String = row.get(0)?;
                let committed_row_version = row
                    .get::<_, Option<i64>>(6)?
                    .map(|value| u64::try_from(value).map_err(|_| rusqlite::Error::InvalidQuery))
                    .transpose()?;
                let binding_handle = row.get::<_, Option<String>>(9)?;
                let binding_generation = row.get::<_, Option<i64>>(10)?;
                let binding_digest = row.get::<_, Option<String>>(11)?;
                let binding = match (binding_handle, binding_generation, binding_digest) {
                    (None, None, None) => None,
                    (Some(handle), Some(generation), Some(digest)) => {
                        Some(LifecycleOperationBinding {
                            execution_handle: ExecutionHandle::parse(handle)
                                .map_err(|_| rusqlite::Error::InvalidQuery)?,
                            fencing_generation: FencingGeneration::from_value(
                                u64::try_from(generation)
                                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                            )
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                            effective_policy_digest: digest
                                .parse::<Sha256Digest>()
                                .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        })
                    }
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                Ok(JournalRow {
                    operation: LifecycleOperation::from_wire(&operation_name)
                        .ok_or(rusqlite::Error::InvalidQuery)?,
                    lease_id: row.get(1)?,
                    caller: row.get(2)?,
                    host: row.get(3)?,
                    reason: row.get(4)?,
                    state: row.get(5)?,
                    committed_row_version,
                    outcome_json: row.get(7)?,
                    error_json: row.get(8)?,
                    binding,
                })
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)
}

fn ensure_same_binding(
    row: &JournalRow,
    operation: LifecycleOperation,
    lease_id: &LeaseId,
    caller: &CallerSubject,
    host: &HostIdentity,
    reason: Option<LeaseReasonCode>,
) -> Result<(), StoreError> {
    if row.operation != operation
        || row.lease_id != lease_id.as_str()
        || row.caller != caller.as_str()
        || row.host != host.as_str()
        || row.reason.as_deref() != reason.map(reason_name)
    {
        Err(StoreError::IdempotencyConflict)
    } else {
        Ok(())
    }
}

fn insert_durable_binding(
    transaction: &Transaction<'_>,
    operation: LifecycleOperation,
    client_request_id: &ClientRequestId,
    binding: &LifecycleOperationBinding,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "INSERT INTO lifecycle_operation_binding (
                client_request_id, operation, execution_handle,
                fencing_generation, effective_policy_digest
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                client_request_id.as_str(),
                operation.wire_name(),
                binding.execution_handle.as_str(),
                i64::try_from(binding.fencing_generation.get())
                    .map_err(|_| StoreError::InvalidRequest)?,
                binding.effective_policy_digest.to_string(),
            ],
        )
        .map_err(|error| {
            if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
                StoreError::IdempotencyConflict
            } else {
                StoreError::DatabaseUnavailable
            }
        })?;
    Ok(())
}

fn ensure_durable_binding(
    transaction: &Transaction<'_>,
    operation: LifecycleOperation,
    client_request_id: &ClientRequestId,
    expected: &LifecycleOperationBinding,
) -> Result<(), StoreError> {
    let actual = transaction
        .query_row(
            "SELECT execution_handle, fencing_generation,
                    effective_policy_digest
             FROM lifecycle_operation_binding
             WHERE client_request_id = ?1 AND operation = ?2",
            params![client_request_id.as_str(), operation.wire_name()],
            |row| {
                let handle: String = row.get(0)?;
                let generation = row.get::<_, i64>(1)?;
                let digest: String = row.get(2)?;
                Ok((handle, generation, digest))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::RecoveryRequired)?;
    let generation = u64::try_from(actual.1).map_err(|_| StoreError::IntegrityCheckFailed)?;
    if actual.0 != expected.execution_handle.as_str()
        || generation != expected.fencing_generation.get()
        || actual.2 != expected.effective_policy_digest.to_string()
    {
        return Err(StoreError::IdempotencyConflict);
    }
    Ok(())
}

fn load_receipt(row: &JournalRow) -> Result<LifecycleOperationReceipt, StoreError> {
    if row.state != "COMMITTED" || row.committed_row_version.is_none() || row.outcome_json.is_none()
    {
        return Err(StoreError::RecoveryRequired);
    }
    let response: IdentityLeaseResponse = serde_json::from_slice(
        row.outcome_json
            .as_deref()
            .ok_or(StoreError::IntegrityCheckFailed)?,
    )
    .map_err(|_| StoreError::IntegrityCheckFailed)?;
    response
        .validate()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if let Some(binding) = &row.binding
        && response.effective_policy_digest != Some(binding.effective_policy_digest)
    {
        return Err(StoreError::IntegrityCheckFailed);
    }
    // A syntactically valid response is not sufficient for replay.  Bind the
    // durable payload back to the journal key before it can be projected;
    // otherwise a damaged or manually altered row could replay a receipt for
    // another lease through this operation's request key.
    if response.lease_id.as_str() != row.lease_id {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let error: Option<AutomationError> = row
        .error_json
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if let Some(error) = &error {
        error
            .validate()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if error.operation != row.operation.automation_operation()
            || error
                .lease_id
                .as_ref()
                .is_some_and(|lease_id| lease_id.as_str() != row.lease_id)
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }
    validate_bound_outcome(
        row.operation,
        row.binding.as_ref(),
        &response,
        error.as_ref(),
    )?;
    Ok(LifecycleOperationReceipt {
        response,
        error,
        replayed: true,
    })
}

fn validate_bound_outcome(
    operation: LifecycleOperation,
    binding: Option<&LifecycleOperationBinding>,
    response: &IdentityLeaseResponse,
    error: Option<&AutomationError>,
) -> Result<(), StoreError> {
    let Some(binding) = binding else {
        return Ok(());
    };
    let optional_identity_matches = || {
        response
            .execution_handle
            .as_ref()
            .is_none_or(|value| value == &binding.execution_handle)
            && response
                .fencing_generation
                .is_none_or(|value| value == binding.fencing_generation)
            && response
                .effective_policy_digest
                .is_none_or(|value| value == binding.effective_policy_digest)
    };
    match (operation, error.is_none()) {
        (LifecycleOperation::Renew, true) => {
            if response.status != LeaseStatus::Renewing
                || response.execution_handle.as_ref() != Some(&binding.execution_handle)
                || response
                    .fencing_generation
                    .is_none_or(|value| value.get() <= binding.fencing_generation.get())
                || response.effective_policy_digest != Some(binding.effective_policy_digest)
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        (
            LifecycleOperation::Renew | LifecycleOperation::Close | LifecycleOperation::Revoke,
            false,
        ) => {
            if !optional_identity_matches() {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        (LifecycleOperation::Close | LifecycleOperation::Revoke, true) => {
            if !matches!(
                response.status,
                LeaseStatus::Closed | LeaseStatus::Revoked | LeaseStatus::Expired
            ) || response.execution_handle.is_some()
                || response.fencing_generation != Some(binding.fencing_generation)
                || response.effective_policy_digest != Some(binding.effective_policy_digest)
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
    }
    Ok(())
}

fn validate_reason(
    operation: LifecycleOperation,
    reason: Option<LeaseReasonCode>,
) -> Result<(), StoreError> {
    let valid = match operation {
        LifecycleOperation::Close => {
            matches!(
                reason,
                Some(LeaseReasonCode::Completed | LeaseReasonCode::WorkerFailed)
            )
        }
        LifecycleOperation::Renew | LifecycleOperation::Revoke => reason.is_none(),
    };
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidRequest)
    }
}

const fn reason_name(reason: LeaseReasonCode) -> &'static str {
    match reason {
        LeaseReasonCode::Completed => "completed",
        LeaseReasonCode::WorkerFailed => "worker-failed",
        _ => "invalid",
    }
}

#[cfg(test)]
#[path = "lifecycle_journal_tests.rs"]
mod tests;
