//! Linux-only private controller lifecycle dispatch.
//!
//! This module is intentionally separate from public MCP dispatch.  It is
//! reached only after the authenticated message channel has proved the peer
//! and the frame discriminator has identified the private lifecycle schema.

use super::{AutomationService, ServiceError};
use crate::automation::{
    attestation::AuthenticatedMessage,
    contracts::{AutomationOperation, LeaseReasonCode},
    lease::ClockSample,
    private_lifecycle::{
        PrivateLifecycleError, PrivateLifecycleOperation, PrivateLifecycleRequest,
        PrivateLifecycleResponse, PrivateLifecycleResult, decode_authenticated_request,
    },
    store::{LifecycleOperation, LifecycleOperationReceipt, StoreError},
};

impl AutomationService {
    /// Dispatch one authenticated private lifecycle frame.  Store errors are
    /// projected back into the private envelope; they never fall through to
    /// public MCP or become an empty successful response.
    pub(super) fn private_lifecycle_wire_from_authenticated_message(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        now: &ClockSample,
        request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
    ) -> Result<Vec<u8>, ServiceError> {
        let request = match decode_authenticated_request(message, &self.authority) {
            Ok(request) => request,
            Err(PrivateLifecycleError::AuthenticationFailed) => {
                return Err(ServiceError::CallerUnauthenticated);
            }
            Err(_) => return Err(ServiceError::InvalidRequest),
        };
        let operation = journal_operation(request.operation);
        let reason = match request.operation {
            PrivateLifecycleOperation::Close => request.reason,
            PrivateLifecycleOperation::Revoke => {
                // The current store writer derives the operator-revoked
                // disposition.  Do not relabel service/recovery reasons as an
                // operator action until those distinct writers exist.
                if request.reason != Some(LeaseReasonCode::OperatorRevoked) {
                    return private_lifecycle_error(&request, StoreError::InvalidRequest);
                }
                None
            }
            PrivateLifecycleOperation::Renew => None,
        };

        // The authenticated record is a live proof, not a one-time parse
        // result. Revalidate immediately before the first store access so a
        // peer/process/controller change during decoding cannot authorize a
        // lifecycle lookup or journal admission.
        message
            .revalidate(&self.authority)
            .map_err(|_| ServiceError::CallerUnauthenticated)?;

        match self.store.preflight_private_lifecycle_operation(
            operation,
            &request.client_request_id,
            &request.lease.lease_id,
            message.subject(),
            message.host_identity(),
            reason,
            &request.lease,
        ) {
            Ok(Some(receipt)) => {
                self.finish_terminal_harness_if_present(&request, &receipt, now)?;
                return private_lifecycle_receipt(&request, receipt);
            }
            Ok(None) => {}
            Err(error) => return private_lifecycle_error(&request, error),
        }

        let current = match self.store.authenticated_response_for_lifecycle(
            &request.lease.lease_id,
            message.subject(),
            message.host_identity(),
        ) {
            Ok(response) => response,
            Err(error) => return private_lifecycle_error(&request, error),
        };
        if current != request.lease {
            return private_lifecycle_error(&request, StoreError::ConcurrentMutation);
        }

        // Renewal performs policy resolution between the preflight and the
        // mutating CAS. Revalidate again at that boundary; close/revoke also
        // take this check so every operation has the same final proof gate.
        message
            .revalidate(&self.authority)
            .map_err(|_| ServiceError::CallerUnauthenticated)?;

        let receipt = match request.operation {
            PrivateLifecycleOperation::Close => {
                let Some(reason) = request.reason else {
                    return private_lifecycle_error(&request, StoreError::InvalidRequest);
                };
                match self.store.close_authenticated_lifecycle_bound(
                    &request.client_request_id,
                    &request.lease.lease_id,
                    message.subject(),
                    message.host_identity(),
                    reason,
                    &request.lease,
                    now,
                ) {
                    Ok(receipt) => receipt,
                    Err(error) => return private_lifecycle_error(&request, error),
                }
            }
            PrivateLifecycleOperation::Revoke => {
                match self.store.revoke_authenticated_lifecycle_bound(
                    &request.client_request_id,
                    &request.lease.lease_id,
                    message.subject(),
                    message.host_identity(),
                    &request.lease,
                    now,
                ) {
                    Ok(receipt) => receipt,
                    Err(error) => return private_lifecycle_error(&request, error),
                }
            }
            PrivateLifecycleOperation::Renew => {
                let stored_request = match self.store.authenticated_request_for_lifecycle(
                    &request.lease.lease_id,
                    message.subject(),
                    message.host_identity(),
                ) {
                    Ok(request) => request,
                    Err(error) => return private_lifecycle_error(&request, error),
                };
                let verified = match self.authority.verify_work_order(
                    message,
                    &stored_request.work_order_authorization,
                    now.wall(),
                ) {
                    Ok(verified) => verified,
                    Err(error) => return private_service_error(&request, error.into()),
                };
                let Some(resolver) = self.activation_resolver.as_ref() else {
                    return private_service_error(
                        &request,
                        ServiceError::LifecycleMutationUnavailable,
                    );
                };
                let activation =
                    match resolver.resolve(&stored_request, &verified, now, request_deadline) {
                        Ok(activation) => activation,
                        Err(_) => {
                            return private_service_error(&request, ServiceError::InvalidRequest);
                        }
                    };
                if !activation.policy.matches_request_binding(
                    &stored_request,
                    message.subject(),
                    message.host_identity(),
                ) {
                    return private_lifecycle_error(&request, StoreError::InvalidRequest);
                }
                let Some(requested_ttl) = request.requested_ttl_seconds else {
                    return private_lifecycle_error(&request, StoreError::InvalidRequest);
                };
                let policy = match activation.policy.for_renewal_ttl(requested_ttl) {
                    Ok(policy) => policy,
                    Err(_) => return private_service_error(&request, ServiceError::InvalidRequest),
                };
                match self.store.renew_authenticated_lifecycle_bound(
                    &request.client_request_id,
                    &request.lease.lease_id,
                    message.subject(),
                    message.host_identity(),
                    &policy,
                    &request.lease,
                    now,
                ) {
                    Ok(receipt) => receipt,
                    Err(error) => return private_lifecycle_error(&request, error),
                }
            }
        };
        self.finish_terminal_harness_if_present(&request, &receipt, now)?;
        private_lifecycle_receipt(&request, receipt)
    }

    fn finish_terminal_harness_if_present(
        &mut self,
        request: &PrivateLifecycleRequest,
        receipt: &LifecycleOperationReceipt,
        now: &ClockSample,
    ) -> Result<(), ServiceError> {
        if receipt.error().is_some()
            || !matches!(
                request.operation,
                PrivateLifecycleOperation::Close | PrivateLifecycleOperation::Revoke
            )
        {
            return Ok(());
        }
        self.finish_held_fixed_harness_for_lease(&request.lease.lease_id, now)
    }
}

fn journal_operation(operation: PrivateLifecycleOperation) -> LifecycleOperation {
    match operation {
        PrivateLifecycleOperation::Renew => LifecycleOperation::Renew,
        PrivateLifecycleOperation::Revoke => LifecycleOperation::Revoke,
        PrivateLifecycleOperation::Close => LifecycleOperation::Close,
    }
}

fn automation_operation(operation: PrivateLifecycleOperation) -> AutomationOperation {
    match operation {
        PrivateLifecycleOperation::Renew => AutomationOperation::LeaseRenew,
        PrivateLifecycleOperation::Revoke => AutomationOperation::LeaseRevoke,
        PrivateLifecycleOperation::Close => AutomationOperation::LeaseClose,
    }
}

fn private_lifecycle_error(
    request: &PrivateLifecycleRequest,
    error: StoreError,
) -> Result<Vec<u8>, ServiceError> {
    if AutomationService::fatal_channel_error(&ServiceError::Store(error)) {
        return Err(ServiceError::Store(error));
    }
    let operation = automation_operation(request.operation);
    let error = match request.operation {
        PrivateLifecycleOperation::Renew => error.renew_automation_error(
            Some(request.client_request_id.clone()),
            &request.lease.lease_id,
        ),
        PrivateLifecycleOperation::Revoke => error.revoke_automation_error(
            Some(request.client_request_id.clone()),
            &request.lease.lease_id,
        ),
        PrivateLifecycleOperation::Close => error.close_automation_error(
            Some(request.client_request_id.clone()),
            &request.lease.lease_id,
        ),
    };
    private_response(request, PrivateLifecycleResult::Error { error }, operation)
}

fn private_service_error(
    request: &PrivateLifecycleRequest,
    error: ServiceError,
) -> Result<Vec<u8>, ServiceError> {
    let operation = automation_operation(request.operation);
    let error = error.automation_error(operation, Some(request.client_request_id.clone()));
    private_response(request, PrivateLifecycleResult::Error { error }, operation)
}

fn private_lifecycle_receipt(
    request: &PrivateLifecycleRequest,
    receipt: LifecycleOperationReceipt,
) -> Result<Vec<u8>, ServiceError> {
    let operation = automation_operation(request.operation);
    let result = match receipt.error().cloned() {
        Some(error) => PrivateLifecycleResult::Error { error },
        None => PrivateLifecycleResult::Lease {
            lease: Box::new(receipt.private_response().clone()),
        },
    };
    private_response(request, result, operation)
}

fn private_response(
    request: &PrivateLifecycleRequest,
    result: PrivateLifecycleResult,
    _operation: AutomationOperation,
) -> Result<Vec<u8>, ServiceError> {
    let response = PrivateLifecycleResponse {
        schema: crate::automation::private_lifecycle::PrivateLifecycleSchema,
        operation: request.operation,
        client_request_id: request.client_request_id.clone(),
        result,
    };
    response
        .validate_for(request)
        .map_err(|_| ServiceError::StoreFailed)?;
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::{
        contracts::RequestedTtlSeconds,
        private_lifecycle::{PrivateLifecycleResult, PrivateLifecycleSchema},
    };

    fn renew_request() -> PrivateLifecycleRequest {
        PrivateLifecycleRequest {
            schema: PrivateLifecycleSchema,
            operation: PrivateLifecycleOperation::Renew,
            client_request_id: "private-renew-service-boundary"
                .parse()
                .unwrap_or_else(|error| panic!("request id: {error}")),
            lease: serde_json::from_str(include_str!(
                "../../../schemas/examples/identity-lease-active.v1.json"
            ))
            .unwrap_or_else(|error| panic!("active lease: {error}")),
            requested_ttl_seconds: Some(
                RequestedTtlSeconds::from_seconds(300)
                    .unwrap_or_else(|error| panic!("ttl: {error}")),
            ),
            reason: None,
        }
    }

    #[test]
    fn no_resolver_refusal_is_local_but_genuine_recovery_debt_is_fatal() {
        let request = renew_request();
        let local = private_service_error(&request, ServiceError::LifecycleMutationUnavailable)
            .unwrap_or_else(|error| panic!("local refusal projection: {error:?}"));
        let response: PrivateLifecycleResponse = serde_json::from_slice(&local)
            .unwrap_or_else(|error| panic!("private response: {error}"));
        assert!(matches!(
            response.result,
            PrivateLifecycleResult::Error { .. }
        ));
        assert!(matches!(
            private_lifecycle_error(&request, StoreError::RecoveryRequired),
            Err(ServiceError::Store(StoreError::RecoveryRequired))
        ));
    }
}
