//! Store-owned, capability-free lifecycle read projections.

use rusqlite::{TransactionBehavior, params};

use crate::automation::{
    contracts::{
        CallerSubject, ClientRequestId, HostIdentity, IdentityLeaseRequest, IdentityLeaseResponse,
        LeaseId, LeaseReasonCode, UtcTimestamp,
    },
    lease::{ClockSample, LeaseControl},
};

use super::{
    StoreError,
    lifecycle_journal::{
        LifecycleOperation, LifecycleOperationAdmission, LifecycleOperationBinding,
        LifecycleOperationReceipt,
    },
    lifecycle_types::{AuthenticatedLifecycleContext, LeaseInspection},
    load, ownership,
};

/// Store-private inputs captured after the authenticated ownership probe.  No
/// caller-supplied optimistic version or control value is retained here: both
/// are reconstructed from the loaded lease row and the authenticated peer.
struct PreparedLifecycleMutation {
    response: IdentityLeaseResponse,
    expected_row_version: u64,
    retention_until: UtcTimestamp,
}

impl PreparedLifecycleMutation {
    fn control(&self) -> Result<LeaseControl<'_>, StoreError> {
        let fencing_generation = self
            .response
            .fencing_generation
            .ok_or(StoreError::InvalidTransition)?;
        Ok(LeaseControl {
            caller_subject: &self.response.caller_subject,
            tenant_id: &self.response.tenant_id,
            run_id: &self.response.run_id,
            role: self.response.role,
            host_identity: &self.response.host_identity,
            fencing_generation,
        })
    }
}

impl super::ReadyStore {
    /// Probe a private lifecycle retry while checking the request's execution
    /// handle and fencing generation against the durable journal binding.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preflight_private_lifecycle_operation(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
        request_response: &IdentityLeaseResponse,
    ) -> Result<Option<LifecycleOperationReceipt>, StoreError> {
        let binding = LifecycleOperationBinding::from_response(request_response)?;
        self.preflight_lifecycle_operation_bound(
            operation,
            client_request_id,
            lease_id,
            caller,
            host,
            reason,
            &binding,
        )
    }

    /// Load the complete lease response only for the authenticated private
    /// lifecycle channel.  The caller/host ownership probe is performed before
    /// full lease reconstruction, and the response never has a public wire
    /// serializer in this module.
    pub(crate) fn authenticated_response_for_lifecycle(
        &mut self,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
    ) -> Result<IdentityLeaseResponse, StoreError> {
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
        let loaded =
            load::lease_by_id(&transaction, lease_id.as_str())?.ok_or(StoreError::LeaseNotFound)?;
        let response = loaded
            .lease
            .identity_response()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if response.lease_id != *lease_id
            || response.caller_subject != *caller
            || response.host_identity != *host
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(response)
    }

    /// Load the canonical request bound to an authenticated lease.  This is a
    /// private service-side policy re-evaluation seam: the request is never a
    /// wire response, and ownership is checked before any request bytes are
    /// parsed.  The durable loader has already validated the lease/request
    /// binding; the equality check below makes that invariant explicit at this
    /// lifecycle boundary as well.
    pub(crate) fn authenticated_request_for_lifecycle(
        &mut self,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
    ) -> Result<IdentityLeaseRequest, StoreError> {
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
        let _loaded =
            load::lease_by_id(&transaction, lease_id.as_str())?.ok_or(StoreError::LeaseNotFound)?;
        let canonical: Vec<u8> = transaction
            .query_row(
                "SELECT r.canonical_request
                 FROM lease_requests r
                 JOIN leases l ON l.request_record_id = r.request_record_id
                 WHERE l.lease_id = ?1",
                params![lease_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let request: IdentityLeaseRequest =
            serde_json::from_slice(&canonical).map_err(|_| StoreError::IntegrityCheckFailed)?;
        if request
            .canonical_authority_json()
            .map_err(|_| StoreError::IntegrityCheckFailed)?
            != canonical
            || request.validate_authorization_binding().is_err()
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(request)
    }

    /// Prepare one authenticated lifecycle context after a raw caller/host
    /// probe. Missing, foreign-caller, and foreign-host requests collapse to
    /// `LeaseNotFound` before lease reconstruction or mutation is possible.
    pub(crate) fn prepare_authenticated_lifecycle(
        &mut self,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
    ) -> Result<AuthenticatedLifecycleContext, StoreError> {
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

        let loaded =
            load::lease_by_id(&transaction, lease_id.as_str())?.ok_or(StoreError::LeaseNotFound)?;
        if loaded.snapshot.lease_id() != lease_id {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let context = AuthenticatedLifecycleContext::from_stored(
            loaded.snapshot.lease_id().clone(),
            loaded.row_version,
            loaded.snapshot.caller_subject().clone(),
            loaded.snapshot.host_identity().clone(),
        );
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(context)
    }

    /// Inspect one lease only after a raw caller/host ownership probe.
    ///
    /// The probe is deliberately the first SQL statement and collapses absent,
    /// foreign-caller, and foreign-host requests to the same redacted result.
    /// Full request/status/clock/audit reconstruction occurs only for an exact
    /// authenticated owner, so a corrupt foreign row cannot become an oracle.
    pub(crate) fn inspect_authenticated(
        &mut self,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
    ) -> Result<LeaseInspection, StoreError> {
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

        let loaded =
            load::lease_by_id(&transaction, lease_id.as_str())?.ok_or(StoreError::LeaseNotFound)?;
        let response = loaded
            .lease
            .identity_response()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let mut projection = LeaseInspection::from_response(&response)?;
        // The optimistic version is an internal input to the sealed process
        // journal only.  It is deliberately not serialized by this type.
        projection.row_version = loaded.row_version;
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(projection)
    }

    /// Apply one authenticated close/revoke mutation behind the store-owned
    /// lifecycle journal.  The wire layer supplies only the request key,
    /// lease ID, authenticated peer, and (for close) the closed reason.  The
    /// lease binding, optimistic version, private control, and replay horizon
    /// all come from durable rows after the ownership probe.
    #[allow(clippy::too_many_arguments)]
    fn mutate_authenticated_lifecycle(
        &mut self,
        operation: LifecycleOperation,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: Option<LeaseReasonCode>,
        policy: Option<&crate::automation::policy::EffectivePolicy>,
        now: &ClockSample,
        binding: Option<&LifecycleOperationBinding>,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        // Exact committed retries must replay the original receipt before
        // loading the now-mutated lease. In particular, renewal advances the
        // fencing generation, so reconstructing a binding from the current
        // response would incorrectly turn a valid retry into a conflict.
        let replay = match binding {
            Some(binding) => self.preflight_lifecycle_operation_bound(
                operation,
                client_request_id,
                lease_id,
                caller,
                host,
                reason,
                binding,
            )?,
            None => self.preflight_lifecycle_operation(
                operation,
                client_request_id,
                lease_id,
                caller,
                host,
                reason,
            )?,
        };
        if let Some(receipt) = replay {
            return Ok(receipt);
        }
        let prepared = self.prepare_lifecycle_mutation(lease_id, caller, host)?;
        if let Some(expected) = binding {
            let actual = LifecycleOperationBinding::from_response(&prepared.response)?;
            if &actual != expected {
                return Err(StoreError::ConcurrentMutation);
            }
        }
        let control = prepared.control()?;
        let admission = match LifecycleOperationBinding::from_response(&prepared.response) {
            Ok(binding) => self.reserve_lifecycle_operation_bound(
                operation,
                client_request_id,
                lease_id,
                caller,
                host,
                reason,
                now.wall(),
                &prepared.retention_until,
                &binding,
            )?,
            // A terminal lease may intentionally redact its old execution
            // handle. The resulting domain-error journal is non-authorizing;
            // preserve the legacy receipt path rather than inventing a new
            // handle merely to bind an already-ended operation.
            Err(StoreError::InvalidTransition) => self.reserve_lifecycle_operation(
                operation,
                client_request_id,
                lease_id,
                caller,
                host,
                reason,
                now.wall(),
                &prepared.retention_until,
            )?,
            Err(error) => return Err(error),
        };
        let reservation = match admission {
            LifecycleOperationAdmission::Replay(receipt) => return Ok(*receipt),
            LifecycleOperationAdmission::Fresh(reservation) => reservation,
        };

        let mutation = match operation {
            LifecycleOperation::Close => self.close_lease(
                lease_id,
                prepared.expected_row_version,
                &control,
                reason.ok_or(StoreError::InvalidRequest)?,
                now,
            )?,
            LifecycleOperation::Revoke => {
                self.revoke_authenticated(lease_id, prepared.expected_row_version, &control, now)?
            }
            LifecycleOperation::Renew => self
                .begin_renewal(
                    lease_id,
                    prepared.expected_row_version,
                    &control,
                    policy.ok_or(StoreError::InvalidRequest)?,
                    now,
                )?
                .map_domain_result(|_| ()),
        };
        let response = mutation
            .committed_response()
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let error = mutation.automation_error(Some(client_request_id.clone()), lease_id)?;
        let committed_row_version = mutation
            .committed_row_version()
            .ok_or(StoreError::IntegrityCheckFailed)?;
        self.complete_lifecycle_operation(
            &reservation,
            response,
            error.as_ref(),
            committed_row_version,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn close_authenticated_lifecycle(
        &mut self,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: LeaseReasonCode,
        now: &ClockSample,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        self.mutate_authenticated_lifecycle(
            LifecycleOperation::Close,
            client_request_id,
            lease_id,
            caller,
            host,
            Some(reason),
            None,
            now,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn close_authenticated_lifecycle_bound(
        &mut self,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        reason: LeaseReasonCode,
        request_response: &IdentityLeaseResponse,
        now: &ClockSample,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        let binding = LifecycleOperationBinding::from_response(request_response)?;
        self.mutate_authenticated_lifecycle(
            LifecycleOperation::Close,
            client_request_id,
            lease_id,
            caller,
            host,
            Some(reason),
            None,
            now,
            Some(&binding),
        )
    }

    /// Renew one authenticated lease through the same durable operation
    /// journal used by close/revoke.  The effective policy is recomputed by the
    /// service from the stored signed request and current operator metadata;
    /// the store applies the existing domain TTL, maximum-session, monotonic
    /// deadline, and fencing-generation checks atomically.
    pub(crate) fn renew_authenticated_lifecycle(
        &mut self,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        policy: &crate::automation::policy::EffectivePolicy,
        now: &ClockSample,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        self.mutate_authenticated_lifecycle(
            LifecycleOperation::Renew,
            client_request_id,
            lease_id,
            caller,
            host,
            None,
            Some(policy),
            now,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn renew_authenticated_lifecycle_bound(
        &mut self,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        policy: &crate::automation::policy::EffectivePolicy,
        request_response: &IdentityLeaseResponse,
        now: &ClockSample,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        let binding = LifecycleOperationBinding::from_response(request_response)?;
        self.mutate_authenticated_lifecycle(
            LifecycleOperation::Renew,
            client_request_id,
            lease_id,
            caller,
            host,
            None,
            Some(policy),
            now,
            Some(&binding),
        )
    }

    pub(crate) fn revoke_authenticated_lifecycle(
        &mut self,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        now: &ClockSample,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        self.mutate_authenticated_lifecycle(
            LifecycleOperation::Revoke,
            client_request_id,
            lease_id,
            caller,
            host,
            None,
            None,
            now,
            None,
        )
    }

    pub(crate) fn revoke_authenticated_lifecycle_bound(
        &mut self,
        client_request_id: &ClientRequestId,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
        request_response: &IdentityLeaseResponse,
        now: &ClockSample,
    ) -> Result<LifecycleOperationReceipt, StoreError> {
        let binding = LifecycleOperationBinding::from_response(request_response)?;
        self.mutate_authenticated_lifecycle(
            LifecycleOperation::Revoke,
            client_request_id,
            lease_id,
            caller,
            host,
            None,
            None,
            now,
            Some(&binding),
        )
    }

    /// Perform the first, redacting ownership probe and load the immutable
    /// lease response used to construct the private control.  The retention
    /// timestamp is independently validated from the request row so journal
    /// retention cannot be chosen by the MCP caller.
    fn prepare_lifecycle_mutation(
        &mut self,
        lease_id: &LeaseId,
        caller: &CallerSubject,
        host: &HostIdentity,
    ) -> Result<PreparedLifecycleMutation, StoreError> {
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
        let loaded =
            load::lease_by_id(&transaction, lease_id.as_str())?.ok_or(StoreError::LeaseNotFound)?;
        let response = loaded
            .lease
            .identity_response()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if response.caller_subject != *caller || response.host_identity != *host {
            return Err(StoreError::LeaseNotFound);
        }
        let (retention_wire, retention_seconds, retention_nanos): (String, i64, i64) = transaction
            .query_row(
                "SELECT r.replay_retain_until_utc,
                            r.replay_retain_until_seconds,
                            r.replay_retain_until_nanos
                     FROM lease_requests r
                     JOIN leases l ON l.request_record_id = r.request_record_id
                     WHERE l.lease_id = ?1",
                params![lease_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let retention_until =
            UtcTimestamp::parse(retention_wire).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let checked = super::records::StoredTimestamp::from_utc(&retention_until)
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if checked.seconds != retention_seconds || checked.nanos != retention_nanos {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let prepared = PreparedLifecycleMutation {
            response,
            expected_row_version: loaded.row_version,
            retention_until,
        };
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(prepared)
    }
}
