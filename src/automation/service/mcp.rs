//! Bounded authenticated MCP service slice with typed lease projections.
//!
//! Provides typed JSON-RPC 2.0 success responses for profile/lease views and
//! durable acquire replay through the store. Public MCP lifecycle requests use
//! only the capability-free, authenticated store journal; execution handles
//! and fencing state remain private to the service/controller channel.

use crate::{
    automation::{
        attestation::AuthenticatedMessage,
        authority::PreparedAuthority,
        contracts::{AutomationError, AutomationErrorCode, AutomationOperation, UtcTimestamp},
        mcp::{
            McpErrorResponse, McpRequestId, McpSuccessResponse, ServiceHealthResult,
            parse_request as parse_mcp_request,
        },
        service::ServiceError,
    },
    config::AppPaths,
    config::MetadataStore,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::automation::{
    contracts::LeaseReasonCode,
    policy::EffectivePolicy,
    store::{LifecycleOperation, LifecycleOperationReceipt, StoreError},
};

/// Process an authenticated MCP wire message and return a typed response.
///
/// Revalidates the authenticated message against current authority, parses the
/// strict MCP request envelope, and dispatches to typed handlers. Lifecycle
/// close/revoke use only store-owned journal inputs; this boundary never
/// spawns a provider.
pub(crate) fn mcp_wire_from_authenticated_message(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    now: &crate::automation::lease::ClockSample,
) -> Result<Vec<u8>, ServiceError> {
    mcp_wire_from_authenticated_message_with_deadline(service, message, now, None)
}

pub(crate) fn mcp_wire_from_authenticated_message_with_deadline(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    now: &crate::automation::lease::ClockSample,
    request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<Vec<u8>, ServiceError> {
    let paths = &service.paths;
    let authority = &service.authority;
    message
        .revalidate(authority)
        .map_err(|_| ServiceError::CallerUnauthenticated)?;

    let Ok(mcp_request) = parse_mcp_request(message.payload()) else {
        return Ok(crate::automation::mcp::handle_one_record(message.payload()));
    };
    // `parse_request` retains the exact authenticated octets. Keep this
    // explicit equality guard at the authority boundary so a future parser or
    // dispatch refactor cannot accidentally authorize a reserialized request
    // under the caller proof for a different byte sequence.
    if mcp_request.authenticated_payload() != message.payload() {
        return Err(ServiceError::CallerUnauthenticated);
    }

    let response_bytes = match mcp_request.operation {
        AutomationOperation::ProfileList => {
            handle_profile_list(paths, authority, message, &mcp_request.id, now.wall())?
        }
        AutomationOperation::ServiceHealth => handle_service_health(service, &mcp_request.id)?,
        AutomationOperation::ProfileReadiness => {
            let crate::automation::mcp::contracts::McpToolParams::ProfileCheck(params) =
                mcp_request.params()
            else {
                return Err(ServiceError::InvalidRequest);
            };
            handle_profile_readiness(
                service,
                message,
                &mcp_request.id,
                &params.profile_uid,
                &params.profile_ref,
                &params.environment,
                params.role,
                params.probe_timeout_milliseconds,
                now.wall(),
                false,
                request_deadline,
            )?
        }
        AutomationOperation::ProfileResolve => {
            let crate::automation::mcp::contracts::McpToolParams::ProfileResolve(request) =
                mcp_request.params()
            else {
                return Err(ServiceError::InvalidRequest);
            };
            let timeout = crate::automation::contracts::ProbeTimeoutMilliseconds::from_value(5_000)
                .map_err(|_| ServiceError::InvalidRequest)?;
            handle_profile_readiness(
                service,
                message,
                &mcp_request.id,
                &request.profile_uid,
                &request.profile_ref,
                &request.environment,
                request.role,
                timeout,
                now.wall(),
                true,
                request_deadline,
            )?
        }
        AutomationOperation::LeaseAcquire => {
            let crate::automation::mcp::contracts::McpToolParams::LeaseAcquire(request) =
                mcp_request.params()
            else {
                return Err(ServiceError::InvalidRequest);
            };
            handle_lease_acquire(
                service,
                message,
                &mcp_request.id,
                request,
                now,
                request_deadline,
            )?
        }
        AutomationOperation::LeaseRenew => {
            let crate::automation::mcp::contracts::McpToolParams::LeaseRenew(params) =
                mcp_request.params()
            else {
                return Err(ServiceError::InvalidRequest);
            };
            handle_lease_renew(
                service,
                message,
                &mcp_request.id,
                params,
                now,
                request_deadline,
            )?
        }
        AutomationOperation::LeaseRevoke => {
            let crate::automation::mcp::contracts::McpToolParams::LeaseRevoke(params) =
                mcp_request.params()
            else {
                return Err(ServiceError::InvalidRequest);
            };
            handle_lease_revoke(service, message, &mcp_request.id, params, now)?
        }
        AutomationOperation::LeaseClose => {
            let crate::automation::mcp::contracts::McpToolParams::LeaseClose(params) =
                mcp_request.params()
            else {
                return Err(ServiceError::InvalidRequest);
            };
            handle_lease_close(service, message, &mcp_request.id, params, now)?
        }
        AutomationOperation::ExecutionStart => {
            handle_unsupported_operation(&mcp_request.id, mcp_request.operation)?
        }
        AutomationOperation::LeaseInspect => {
            let crate::automation::mcp::contracts::McpToolParams::LeaseInspect(params) =
                mcp_request.params()
            else {
                return Err(ServiceError::InvalidRequest);
            };
            handle_lease_inspect(service, message, &mcp_request.id, params)?
        }
    };

    if response_bytes.len() > crate::automation::mcp::MAX_RECORD_BYTES {
        return Err(ServiceError::StoreFailed);
    }

    Ok(response_bytes)
}

fn handle_lease_inspect(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    params: &crate::automation::mcp::contracts::LeaseInspectParams,
) -> Result<Vec<u8>, ServiceError> {
    let response = match service.store.inspect_authenticated(
        &params.lease_id,
        message.subject(),
        message.host_identity(),
    ) {
        Ok(view) => {
            let response = McpSuccessResponse::lease_inspection(request_id.clone(), &view);
            serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)?
        }
        Err(error) => {
            if super::AutomationService::fatal_channel_error(&ServiceError::Store(error)) {
                return Err(ServiceError::Store(error));
            }
            let response = McpErrorResponse::redacted(
                Some(request_id.clone()),
                error.inspect_automation_error(
                    Some(params.client_request_id.clone()),
                    &params.lease_id,
                ),
            );
            serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)?
        }
    };
    Ok(response)
}

fn handle_lease_acquire(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    request: &crate::automation::contracts::IdentityLeaseRequest,
    now: &crate::automation::lease::ClockSample,
    request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<Vec<u8>, ServiceError> {
    match service.acquire_from_authenticated_request_with_deadline(
        message,
        request,
        now,
        request_deadline,
    ) {
        Ok(response) => {
            let response = McpSuccessResponse::lease(request_id.clone(), &response);
            serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
        }
        Err(error) => {
            if super::AutomationService::fatal_channel_error(&error) {
                return Err(error);
            }
            let automation_error = error.automation_error(
                AutomationOperation::LeaseAcquire,
                Some(request.client_request_id.clone()),
            );
            let response = McpErrorResponse::redacted(Some(request_id.clone()), automation_error);
            serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn handle_lease_renew(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    params: &crate::automation::mcp::contracts::LeaseRenewParams,
    now: &crate::automation::lease::ClockSample,
    request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<Vec<u8>, ServiceError> {
    message
        .revalidate(&service.authority)
        .map_err(|_| ServiceError::CallerUnauthenticated)?;
    // A committed retry must replay before readiness/policy work. This keeps
    // the original operation result stable even when the current adapter is
    // unavailable, while a pending row remains a typed recovery refusal.
    match service.store.preflight_lifecycle_operation(
        LifecycleOperation::Renew,
        &params.client_request_id,
        &params.lease_id,
        message.subject(),
        message.host_identity(),
        None,
    ) {
        Ok(Some(receipt)) => return lifecycle_receipt_response(request_id, &receipt),
        Ok(None) => {}
        Err(error) => {
            return lifecycle_store_error(
                request_id,
                AutomationOperation::LeaseRenew,
                &params.client_request_id,
                &params.lease_id,
                error,
            );
        }
    }
    let policy = match current_renewal_policy(service, message, params, now, request_deadline) {
        Ok(policy) => policy,
        Err(error) => {
            return lifecycle_service_error(
                request_id,
                AutomationOperation::LeaseRenew,
                &params.client_request_id,
                &params.lease_id,
                error,
            );
        }
    };
    // Policy evaluation can call an external readiness adapter. Revalidate
    // immediately before entering the mutating journal so that adapter work
    // cannot outlive the authenticated peer proof.
    message
        .revalidate(&service.authority)
        .map_err(|_| ServiceError::CallerUnauthenticated)?;
    let receipt = service.store.renew_authenticated_lifecycle(
        &params.client_request_id,
        &params.lease_id,
        message.subject(),
        message.host_identity(),
        &policy,
        now,
    );
    lifecycle_store_result(
        request_id,
        AutomationOperation::LeaseRenew,
        &params.client_request_id,
        &params.lease_id,
        receipt,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn handle_lease_renew(
    _service: &mut super::AutomationService,
    _message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    params: &crate::automation::mcp::contracts::LeaseRenewParams,
    _now: &crate::automation::lease::ClockSample,
    _request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<Vec<u8>, ServiceError> {
    handle_lifecycle_mutation_refusal(
        request_id,
        AutomationOperation::LeaseRenew,
        &params.client_request_id,
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn handle_lease_revoke(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    params: &crate::automation::mcp::contracts::LeaseRevokeParams,
    now: &crate::automation::lease::ClockSample,
) -> Result<Vec<u8>, ServiceError> {
    message
        .revalidate(&service.authority)
        .map_err(|_| ServiceError::CallerUnauthenticated)?;
    let receipt = service.store.revoke_authenticated_lifecycle(
        &params.client_request_id,
        &params.lease_id,
        message.subject(),
        message.host_identity(),
        now,
    );
    lifecycle_store_result(
        request_id,
        AutomationOperation::LeaseRevoke,
        &params.client_request_id,
        &params.lease_id,
        receipt,
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn handle_lease_close(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    params: &crate::automation::mcp::contracts::LeaseCloseParams,
    now: &crate::automation::lease::ClockSample,
) -> Result<Vec<u8>, ServiceError> {
    message
        .revalidate(&service.authority)
        .map_err(|_| ServiceError::CallerUnauthenticated)?;
    let reason = match params.reason {
        crate::automation::mcp::contracts::CloseReason::Completed => LeaseReasonCode::Completed,
        crate::automation::mcp::contracts::CloseReason::WorkerFailed => {
            LeaseReasonCode::WorkerFailed
        }
    };
    let receipt = service.store.close_authenticated_lifecycle(
        &params.client_request_id,
        &params.lease_id,
        message.subject(),
        message.host_identity(),
        reason,
        now,
    );
    lifecycle_store_result(
        request_id,
        AutomationOperation::LeaseClose,
        &params.client_request_id,
        &params.lease_id,
        receipt,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn handle_lease_revoke(
    _service: &mut super::AutomationService,
    _message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    params: &crate::automation::mcp::contracts::LeaseRevokeParams,
    _now: &crate::automation::lease::ClockSample,
) -> Result<Vec<u8>, ServiceError> {
    handle_lifecycle_mutation_refusal(
        request_id,
        AutomationOperation::LeaseRevoke,
        &params.client_request_id,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn handle_lease_close(
    _service: &mut super::AutomationService,
    _message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    params: &crate::automation::mcp::contracts::LeaseCloseParams,
    _now: &crate::automation::lease::ClockSample,
) -> Result<Vec<u8>, ServiceError> {
    handle_lifecycle_mutation_refusal(
        request_id,
        AutomationOperation::LeaseClose,
        &params.client_request_id,
    )
}

/// Keep any lifecycle path fail-closed when current policy cannot be
/// recomputed and bound before entering the durable lifecycle journal.
/// `StoreUnavailable` is deliberately a common error code: the published
/// error contract then carries the safe correlation ID but no lease control,
/// row version, generation, or capability fields.
fn handle_lifecycle_mutation_refusal(
    request_id: &McpRequestId,
    operation: AutomationOperation,
    client_request_id: &crate::automation::contracts::ClientRequestId,
) -> Result<Vec<u8>, ServiceError> {
    let error = ServiceError::LifecycleMutationUnavailable
        .automation_error(operation, Some(client_request_id.clone()));
    let response = McpErrorResponse::redacted(Some(request_id.clone()), error);
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn current_renewal_policy(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    params: &crate::automation::mcp::contracts::LeaseRenewParams,
    now: &crate::automation::lease::ClockSample,
    request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<EffectivePolicy, ServiceError> {
    // The ownership probe is performed before loading or parsing the signed
    // request. The request is never taken from the public MCP payload.
    message
        .revalidate(&service.authority)
        .map_err(|_| ServiceError::CallerUnauthenticated)?;
    let stored_request = service.store.authenticated_request_for_lifecycle(
        &params.lease_id,
        message.subject(),
        message.host_identity(),
    )?;
    let verified = service
        .authority
        .verify_work_order(
            message,
            &stored_request.work_order_authorization,
            now.wall(),
        )
        .map_err(ServiceError::from)?;
    if verified.authorization() != &stored_request.work_order_authorization {
        return Err(ServiceError::AuthorizationInvalid);
    }
    let Some(resolver) = service.activation_resolver.as_ref() else {
        return Err(ServiceError::LifecycleMutationUnavailable);
    };
    let activation = resolver
        .resolve(&stored_request, &verified, now, request_deadline)
        .map_err(|_| ServiceError::InvalidRequest)?;
    if !activation.policy.matches_request_binding(
        &stored_request,
        message.subject(),
        message.host_identity(),
    ) {
        return Err(ServiceError::InvalidRequest);
    }
    activation
        .policy
        .for_renewal_ttl(params.requested_ttl_seconds)
        .map_err(|_| ServiceError::InvalidRequest)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lifecycle_store_result(
    request_id: &McpRequestId,
    operation: AutomationOperation,
    client_request_id: &crate::automation::contracts::ClientRequestId,
    lease_id: &crate::automation::contracts::LeaseId,
    result: Result<LifecycleOperationReceipt, StoreError>,
) -> Result<Vec<u8>, ServiceError> {
    match result {
        Ok(receipt) => lifecycle_receipt_response(request_id, &receipt),
        Err(error) => {
            lifecycle_store_error(request_id, operation, client_request_id, lease_id, error)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lifecycle_receipt_response(
    request_id: &McpRequestId,
    receipt: &LifecycleOperationReceipt,
) -> Result<Vec<u8>, ServiceError> {
    if let Some(error) = receipt.error().cloned() {
        let response = McpErrorResponse::redacted(Some(request_id.clone()), error);
        return serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed);
    }
    let response = McpSuccessResponse::lease(request_id.clone(), receipt.private_response());
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lifecycle_store_error(
    request_id: &McpRequestId,
    operation: AutomationOperation,
    client_request_id: &crate::automation::contracts::ClientRequestId,
    lease_id: &crate::automation::contracts::LeaseId,
    error: StoreError,
) -> Result<Vec<u8>, ServiceError> {
    if super::AutomationService::fatal_channel_error(&ServiceError::Store(error)) {
        return Err(ServiceError::Store(error));
    }
    let mut projected = match operation {
        AutomationOperation::LeaseRenew => {
            error.renew_automation_error(Some(client_request_id.clone()), lease_id)
        }
        AutomationOperation::LeaseRevoke => {
            error.revoke_automation_error(Some(client_request_id.clone()), lease_id)
        }
        AutomationOperation::LeaseClose => {
            error.close_automation_error(Some(client_request_id.clone()), lease_id)
        }
        _ => return Err(ServiceError::InvalidRequest),
    };
    // A request-key conflict can refer to a different lease or caller. Keep
    // the public response correlation-only rather than turning the conflict
    // into a lease existence oracle.
    if error == StoreError::IdempotencyConflict {
        projected.lease_id = None;
    }
    let response = McpErrorResponse::redacted(Some(request_id.clone()), projected);
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lifecycle_service_error(
    request_id: &McpRequestId,
    operation: AutomationOperation,
    client_request_id: &crate::automation::contracts::ClientRequestId,
    lease_id: &crate::automation::contracts::LeaseId,
    error: ServiceError,
) -> Result<Vec<u8>, ServiceError> {
    if super::AutomationService::fatal_channel_error(&error) {
        return Err(error);
    }
    let idempotency_conflict =
        matches!(error, ServiceError::Store(StoreError::IdempotencyConflict));
    let mut projected = match error {
        ServiceError::Store(error) => match operation {
            AutomationOperation::LeaseRenew => {
                error.renew_automation_error(Some(client_request_id.clone()), lease_id)
            }
            AutomationOperation::LeaseRevoke => {
                error.revoke_automation_error(Some(client_request_id.clone()), lease_id)
            }
            AutomationOperation::LeaseClose => {
                error.close_automation_error(Some(client_request_id.clone()), lease_id)
            }
            _ => return Err(ServiceError::InvalidRequest),
        },
        error => error.automation_error(operation, Some(client_request_id.clone())),
    };
    if idempotency_conflict {
        projected.lease_id = None;
    }
    let response = McpErrorResponse::redacted(Some(request_id.clone()), projected);
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

#[allow(clippy::too_many_arguments)]
fn handle_profile_readiness(
    service: &mut super::AutomationService,
    message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    profile_uid: &crate::automation::contracts::ProfileUid,
    profile_ref: &crate::automation::contracts::ProfileRef,
    environment: &crate::automation::contracts::EnvironmentName,
    role: crate::automation::contracts::AgentRole,
    timeout: crate::automation::contracts::ProbeTimeoutMilliseconds,
    now: &UtcTimestamp,
    resolution: bool,
    request_deadline: Option<crate::automation::profile_readiness::ProbeDeadline>,
) -> Result<Vec<u8>, ServiceError> {
    let readiness = service.evaluate_profile_readiness_with_deadline(
        message.subject(),
        message.host_identity(),
        profile_uid,
        profile_ref,
        environment,
        role,
        timeout,
        now,
        request_deadline,
    )?;
    let response = if resolution {
        McpSuccessResponse::profile_resolution(request_id.clone(), readiness)
    } else {
        McpSuccessResponse::profile_readiness(request_id.clone(), readiness)
    };
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

fn handle_profile_list(
    paths: &AppPaths,
    authority: &PreparedAuthority,
    message: &AuthenticatedMessage<'_>,
    request_id: &McpRequestId,
    _now: &UtcTimestamp,
) -> Result<Vec<u8>, ServiceError> {
    let metadata_store = MetadataStore::new(paths.clone());
    let config = metadata_store
        .load_config_for_diagnostics()
        .map_err(|_| ServiceError::InvalidRequest)?;
    if !config.is_authoritative() {
        return Err(ServiceError::InvalidRequest);
    }

    let controller = authority
        .controllers()
        .iter()
        .find(|c| c.subject() == message.subject())
        .ok_or(ServiceError::CallerUnauthenticated)?;

    let filtered_profiles: Vec<_> = config
        .profiles
        .iter()
        .filter(|(_, profile)| controller.allows_profile(profile.profile_uid(), profile.provider()))
        .map(|(id, profile)| profile.automation_view(id))
        .collect();

    let response = McpSuccessResponse::profile_list(request_id.clone(), filtered_profiles);
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

fn handle_service_health(
    service: &mut super::AutomationService,
    request_id: &McpRequestId,
) -> Result<Vec<u8>, ServiceError> {
    // Dispatch occurs only after message-scoped authentication and authority
    // revalidation above.  The store contributes only its sealed, read-only
    // health projection; unproven provider/profile/export gates stay false.
    let health = ServiceHealthResult::from_authenticated_service(service.store.health_projection());
    let response = McpSuccessResponse::service_health(request_id.clone(), health);
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

fn handle_unsupported_operation(
    request_id: &McpRequestId,
    operation: AutomationOperation,
) -> Result<Vec<u8>, ServiceError> {
    let automation_error = AutomationError {
        schema: crate::automation::contracts::AutomationErrorSchema,
        operation,
        code: AutomationErrorCode::InvalidRequest,
        client_request_id: None,
        lease_id: None,
    };
    let response = McpErrorResponse::redacted(Some(request_id.clone()), automation_error);
    serde_json::to_vec(&response).map_err(|_| ServiceError::StoreFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_mutations_remain_redacted_until_operation_replay_exists() {
        let client_request_id = "req_01ARZ3NDEKTSV4RRFFQ69G5FAV"
            .parse()
            .unwrap_or_else(|error| panic!("client request id: {error}"));
        for operation in [
            AutomationOperation::LeaseRenew,
            AutomationOperation::LeaseRevoke,
            AutomationOperation::LeaseClose,
        ] {
            let request_id = McpRequestId::String("request-1".to_owned());
            let bytes =
                handle_lifecycle_mutation_refusal(&request_id, operation, &client_request_id)
                    .unwrap_or_else(|error| panic!("sealed lifecycle response: {error:?}"));
            let response: McpErrorResponse = serde_json::from_slice(&bytes)
                .unwrap_or_else(|error| panic!("sealed lifecycle JSON: {error}"));
            assert_eq!(response.id, Some(request_id));
            assert_eq!(response.error.code, -32_000);
            let error = response
                .error
                .data
                .as_ref()
                .unwrap_or_else(|| panic!("sealed lifecycle response must carry stable error"));
            assert_eq!(error.operation, operation);
            assert_eq!(error.code, AutomationErrorCode::StoreUnavailable);
            assert_eq!(error.client_request_id, Some(client_request_id.clone()));
            assert!(error.lease_id.is_none());
            let rendered = String::from_utf8_lossy(&bytes);
            assert!(!rendered.contains("expected_row_version"));
            assert!(!rendered.contains("fencing_generation"));
        }
    }
}
