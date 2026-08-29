//! Private lifecycle authority envelopes, separate from public MCP receipts.
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    attestation::{AttestationError, AuthenticatedMessage},
    authority::{AuthenticationAssurance, PreparedAuthority},
    contracts::{
        AutomationError, AutomationOperation, ClientRequestId, ContractValidationError,
        ExecutionHandle, FencingGeneration, IdentityLeaseResponse, LeaseReasonCode, LeaseStatus,
        RequestedTtlSeconds,
    },
    json,
    policy::EffectivePolicy,
};

pub(crate) const PRIVATE_LIFECYCLE_SCHEMA: &str = "ctxlane.identity-lease-lifecycle-private/v1";

/// Recognize a private lifecycle record before legacy acquisition/MCP parsing.
pub(crate) fn is_private_lifecycle_frame(payload: &[u8]) -> bool {
    if !json::has_top_level_key(payload, "schema") {
        return false;
    }
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    document.get("schema").and_then(serde_json::Value::as_str) == Some(PRIVATE_LIFECYCLE_SCHEMA)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum PrivateLifecycleOperation {
    Renew,
    Revoke,
    Close,
}

impl PrivateLifecycleOperation {
    const fn automation_operation(self) -> AutomationOperation {
        match self {
            Self::Renew => AutomationOperation::LeaseRenew,
            Self::Revoke => AutomationOperation::LeaseRevoke,
            Self::Close => AutomationOperation::LeaseClose,
        }
    }

    fn accepts_reason(self, reason: Option<LeaseReasonCode>) -> bool {
        match self {
            Self::Renew => reason.is_none(),
            Self::Revoke => reason.is_some_and(|reason| {
                matches!(
                    reason,
                    LeaseReasonCode::OperatorRevoked
                        | LeaseReasonCode::PolicyRevoked
                        | LeaseReasonCode::PrincipalMismatch
                        | LeaseReasonCode::HeartbeatLost
                        | LeaseReasonCode::ProcessUnverifiable
                        | LeaseReasonCode::GenerationSuperseded
                        | LeaseReasonCode::RenewalAcknowledgementFailed
                        | LeaseReasonCode::ServiceRecovery
                        | LeaseReasonCode::InternalError
                )
            }),
            Self::Close => reason.is_some_and(|reason| {
                matches!(
                    reason,
                    LeaseReasonCode::Completed | LeaseReasonCode::WorkerFailed
                )
            }),
        }
    }
}

/// Full lease identity is private; `row_version` never crosses this wire.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrivateLifecycleRequest {
    pub(crate) schema: PrivateLifecycleSchema,
    pub(crate) operation: PrivateLifecycleOperation,
    pub(crate) client_request_id: ClientRequestId,
    pub(crate) lease: IdentityLeaseResponse,
    pub(crate) requested_ttl_seconds: Option<RequestedTtlSeconds>,
    pub(crate) reason: Option<LeaseReasonCode>,
}

impl PrivateLifecycleRequest {
    pub(crate) fn validate(&self) -> Result<(), ContractValidationError> {
        if self.lease.status != LeaseStatus::Active && self.lease.status != LeaseStatus::Renewing {
            return Err(ContractValidationError::InvalidResponseInvariant(
                "private lifecycle requests require an active or renewing lease",
            ));
        }
        if self.lease.execution_handle.is_none()
            || self.lease.fencing_generation.is_none()
            || self.lease.effective_policy_digest.is_none()
        {
            return Err(ContractValidationError::InvalidResponseInvariant(
                "private lifecycle requests require execution identity and policy metadata",
            ));
        }
        self.lease.validate()?;
        let valid_shape = match self.operation {
            PrivateLifecycleOperation::Renew => {
                self.requested_ttl_seconds.is_some() && self.reason.is_none()
            }
            PrivateLifecycleOperation::Revoke => {
                self.requested_ttl_seconds.is_none()
                    && self.reason.is_some_and(|reason| {
                        matches!(
                            reason,
                            LeaseReasonCode::OperatorRevoked
                                | LeaseReasonCode::PolicyRevoked
                                | LeaseReasonCode::PrincipalMismatch
                                | LeaseReasonCode::HeartbeatLost
                                | LeaseReasonCode::ProcessUnverifiable
                                | LeaseReasonCode::GenerationSuperseded
                                | LeaseReasonCode::RenewalAcknowledgementFailed
                                | LeaseReasonCode::ServiceRecovery
                                | LeaseReasonCode::InternalError
                        )
                    })
            }
            PrivateLifecycleOperation::Close => {
                self.requested_ttl_seconds.is_none()
                    && self.reason.is_some_and(|reason| {
                        matches!(
                            reason,
                            LeaseReasonCode::Completed | LeaseReasonCode::WorkerFailed
                        )
                    })
            }
        };
        if valid_shape {
            Ok(())
        } else {
            Err(ContractValidationError::InvalidResponseInvariant(
                "private lifecycle fields do not match the operation",
            ))
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrivateLifecycleResponse {
    pub(crate) schema: PrivateLifecycleSchema,
    pub(crate) operation: PrivateLifecycleOperation,
    pub(crate) client_request_id: ClientRequestId,
    pub(crate) result: PrivateLifecycleResult,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum PrivateLifecycleResult {
    Lease { lease: Box<IdentityLeaseResponse> },
    Error { error: AutomationError },
}

impl PrivateLifecycleResponse {
    pub(crate) fn validate_for(
        &self,
        request: &PrivateLifecycleRequest,
    ) -> Result<(), ContractValidationError> {
        if self.operation != request.operation
            || self.client_request_id != request.client_request_id
        {
            return Err(ContractValidationError::InvalidResponseInvariant(
                "private lifecycle response correlation does not match the request",
            ));
        }
        match &self.result {
            PrivateLifecycleResult::Lease { lease } => {
                lease.validate()?;
                if !same_lease_binding(lease, &request.lease) {
                    return Err(ContractValidationError::InvalidResponseInvariant(
                        "private lifecycle response is not bound to the request lease",
                    ));
                }
                match self.operation {
                    PrivateLifecycleOperation::Renew => {
                        let old_generation = request.lease.fencing_generation.ok_or(
                            ContractValidationError::InvalidResponseInvariant(
                                "private lifecycle renewal request has no fencing generation",
                            ),
                        )?;
                        let new_generation = lease.fencing_generation.ok_or(
                            ContractValidationError::InvalidResponseInvariant(
                                "private lifecycle renewal response has no fencing generation",
                            ),
                        )?;
                        if lease.status != LeaseStatus::Renewing
                            || lease.execution_handle != request.lease.execution_handle
                            || new_generation.get() <= old_generation.get()
                        {
                            return Err(ContractValidationError::InvalidResponseInvariant(
                                "private lifecycle renewal did not advance the bound execution generation",
                            ));
                        }
                    }
                    PrivateLifecycleOperation::Revoke => {
                        let reason = request.reason.ok_or(
                            ContractValidationError::InvalidResponseInvariant(
                                "private lifecycle revoke request has no reason",
                            ),
                        )?;
                        if lease.reason_code != Some(reason)
                            || !revoke_status_accepts_reason(lease.status, reason)
                        {
                            return Err(ContractValidationError::InvalidResponseInvariant(
                                "private lifecycle revoke response reason is incompatible",
                            ));
                        }
                    }
                    PrivateLifecycleOperation::Close => {
                        if lease.status != LeaseStatus::Closed
                            || lease.reason_code != request.reason
                        {
                            return Err(ContractValidationError::InvalidResponseInvariant(
                                "private lifecycle close response reason is incompatible",
                            ));
                        }
                    }
                }
                Ok(())
            }
            PrivateLifecycleResult::Error { error } => {
                error.validate()?;
                if error.operation != self.operation.automation_operation()
                    || error.client_request_id.as_ref() != Some(&self.client_request_id)
                    || error
                        .lease_id
                        .as_ref()
                        .is_some_and(|lease_id| lease_id != &request.lease.lease_id)
                {
                    return Err(ContractValidationError::InvalidResponseInvariant(
                        "private lifecycle error is not correlated to the request",
                    ));
                }
                Ok(())
            }
        }
    }
}

fn same_lease_binding(left: &IdentityLeaseResponse, right: &IdentityLeaseResponse) -> bool {
    left.lease_id == right.lease_id
        && left.tenant_id == right.tenant_id
        && left.work_order_id == right.work_order_id
        && left.work_order_digest == right.work_order_digest
        && left.run_id == right.run_id
        && left.attempt_id == right.attempt_id
        && left.role == right.role
        && left.provider == right.provider
        && left.profile_uid == right.profile_uid
        && left.profile_ref == right.profile_ref
        && left.repository == right.repository
        && left.workspace_id == right.workspace_id
        && left.environment == right.environment
        && left.caller_subject == right.caller_subject
        && left.host_identity == right.host_identity
}

const fn revoke_status_accepts_reason(status: LeaseStatus, reason: LeaseReasonCode) -> bool {
    match reason {
        LeaseReasonCode::InternalError => matches!(status, LeaseStatus::Error),
        LeaseReasonCode::ProcessUnverifiable | LeaseReasonCode::ServiceRecovery => {
            matches!(status, LeaseStatus::Revoked | LeaseStatus::Error)
        }
        LeaseReasonCode::OperatorRevoked
        | LeaseReasonCode::PolicyRevoked
        | LeaseReasonCode::PrincipalMismatch
        | LeaseReasonCode::HeartbeatLost
        | LeaseReasonCode::GenerationSuperseded
        | LeaseReasonCode::RenewalAcknowledgementFailed => matches!(status, LeaseStatus::Revoked),
        LeaseReasonCode::Completed
        | LeaseReasonCode::WorkerFailed
        | LeaseReasonCode::LeaseExpired
        | LeaseReasonCode::MaximumLifetimeReached => false,
    }
}

/// Non-serializable execution identity from the authenticated store boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PrivateLifecycleExecutionBinding {
    execution_handle: ExecutionHandle,
    fencing_generation: FencingGeneration,
}

impl PrivateLifecycleExecutionBinding {
    fn new(execution_handle: ExecutionHandle, fencing_generation: FencingGeneration) -> Self {
        Self {
            execution_handle,
            fencing_generation,
        }
    }

    fn from_request(request: &PrivateLifecycleRequest) -> Result<Self, PrivateLifecycleError> {
        Ok(Self::new(
            request
                .lease
                .execution_handle
                .clone()
                .ok_or(PrivateLifecycleError::ExecutionBindingMismatch)?,
            request
                .lease
                .fencing_generation
                .ok_or(PrivateLifecycleError::ExecutionBindingMismatch)?,
        ))
    }

    #[must_use]
    pub(crate) fn execution_handle(&self) -> &ExecutionHandle {
        &self.execution_handle
    }

    #[must_use]
    pub(crate) const fn fencing_generation(&self) -> FencingGeneration {
        self.fencing_generation
    }
}

/// Non-wire policy input carried by the typed handoff.
#[derive(Clone, Debug)]
pub(crate) struct PrivateLifecyclePolicyInput {
    policy: EffectivePolicy,
}

impl PrivateLifecyclePolicyInput {
    fn new(policy: EffectivePolicy) -> Self {
        Self { policy }
    }

    #[must_use]
    pub(crate) const fn policy(&self) -> &EffectivePolicy {
        &self.policy
    }
}

/// Sealed, non-wire handoff for an authenticated request.
#[derive(Debug)]
pub(crate) struct PrivateLifecycleHandoff {
    request: PrivateLifecycleRequest,
    execution_binding: PrivateLifecycleExecutionBinding,
    reason: Option<LeaseReasonCode>,
    current_policy: Option<PrivateLifecyclePolicyInput>,
}

impl PrivateLifecycleHandoff {
    fn new(
        request: PrivateLifecycleRequest,
        execution_binding: PrivateLifecycleExecutionBinding,
        reason: Option<LeaseReasonCode>,
        current_policy: Option<PrivateLifecyclePolicyInput>,
    ) -> Result<Self, PrivateLifecycleError> {
        request
            .validate()
            .map_err(|_| PrivateLifecycleError::InvalidPayload)?;
        let request_binding = PrivateLifecycleExecutionBinding::from_request(&request)?;
        if request_binding != execution_binding {
            return Err(PrivateLifecycleError::ExecutionBindingMismatch);
        }
        if !request.operation.accepts_reason(reason) || request.reason != reason {
            return Err(PrivateLifecycleError::ReasonMismatch);
        }
        match (request.operation, current_policy.as_ref()) {
            (PrivateLifecycleOperation::Renew, Some(policy)) => {
                validate_current_policy(&request, policy.policy())?;
            }
            (PrivateLifecycleOperation::Renew, None) => {
                return Err(PrivateLifecycleError::CurrentPolicyMissing);
            }
            (PrivateLifecycleOperation::Revoke | PrivateLifecycleOperation::Close, Some(_)) => {
                return Err(PrivateLifecycleError::CurrentPolicyUnexpected);
            }
            (PrivateLifecycleOperation::Revoke | PrivateLifecycleOperation::Close, None) => {}
        }
        Ok(Self {
            request,
            execution_binding,
            reason,
            current_policy,
        })
    }

    #[must_use]
    pub(crate) fn request(&self) -> &PrivateLifecycleRequest {
        &self.request
    }

    #[must_use]
    pub(crate) fn execution_binding(&self) -> &PrivateLifecycleExecutionBinding {
        &self.execution_binding
    }

    #[must_use]
    pub(crate) const fn reason(&self) -> Option<LeaseReasonCode> {
        self.reason
    }

    #[must_use]
    pub(crate) fn current_policy(&self) -> Option<&EffectivePolicy> {
        self.current_policy
            .as_ref()
            .map(PrivateLifecyclePolicyInput::policy)
    }
}

fn validate_current_policy(
    request: &PrivateLifecycleRequest,
    policy: &EffectivePolicy,
) -> Result<(), PrivateLifecycleError> {
    let requested_ttl = request
        .requested_ttl_seconds
        .ok_or(PrivateLifecycleError::CurrentPolicyMismatch)?;
    let lease = &request.lease;
    let bound = policy.client_request_id == request.client_request_id
        && policy.tenant_id == lease.tenant_id
        && policy.work_order_id == lease.work_order_id
        && policy.work_order_digest == lease.work_order_digest
        && policy.run_id == lease.run_id
        && policy.attempt_id == lease.attempt_id
        && policy.role == lease.role
        && policy.provider == lease.provider
        && policy.profile_uid == lease.profile_uid
        && policy.profile_ref == lease.profile_ref
        && policy.repository == lease.repository
        && policy.workspace_id == lease.workspace_id
        && policy.environment == lease.environment
        && policy.caller_subject == lease.caller_subject
        && policy.host_identity == lease.host_identity
        && lease.auth_mode == Some(policy.auth_mode)
        && lease.isolation == Some(policy.isolation)
        && policy.requested_ttl_seconds == requested_ttl.get()
        && policy.requested_ttl_seconds <= policy.maximum_ttl_seconds
        && policy.requested_ttl_seconds <= policy.maximum_session_seconds;
    if bound {
        Ok(())
    } else {
        Err(PrivateLifecycleError::CurrentPolicyMismatch)
    }
}

/// A fixed-schema string distinct from the public lease schema.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) struct PrivateLifecycleSchema;

impl Serialize for PrivateLifecycleSchema {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(PRIVATE_LIFECYCLE_SCHEMA)
    }
}

impl<'de> Deserialize<'de> for PrivateLifecycleSchema {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if String::deserialize(deserializer)? == PRIVATE_LIFECYCLE_SCHEMA {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(
                "unsupported private lifecycle schema",
            ))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum PrivateLifecycleError {
    #[error("private lifecycle caller authentication failed")]
    AuthenticationFailed,
    #[error("private lifecycle payload is invalid")]
    InvalidPayload,
    #[error("private lifecycle adapter is unavailable")]
    AdapterUnavailable,
    #[error("private lifecycle execution identity binding does not match the request")]
    ExecutionBindingMismatch,
    #[error("private lifecycle current policy input is required for renewal")]
    CurrentPolicyMissing,
    #[error("private lifecycle current policy input is not valid for the request")]
    CurrentPolicyMismatch,
    #[error("private lifecycle current policy input is not valid for this operation")]
    CurrentPolicyUnexpected,
    #[error("private lifecycle operation reason does not match the request")]
    ReasonMismatch,
}

impl From<AttestationError> for PrivateLifecycleError {
    fn from(_: AttestationError) -> Self {
        Self::AuthenticationFailed
    }
}
/// Decode a message after Linux per-record authentication/revalidation.
pub(crate) fn decode_authenticated_request(
    message: &AuthenticatedMessage<'_>,
    authority: &PreparedAuthority,
) -> Result<PrivateLifecycleRequest, PrivateLifecycleError> {
    if message.assurance() != AuthenticationAssurance::LinuxMessageAuthenticated {
        return Err(PrivateLifecycleError::AuthenticationFailed);
    }
    message.revalidate(authority)?;
    json::validate_unique_document(message.payload())
        .map_err(|_| PrivateLifecycleError::InvalidPayload)?;
    let request: PrivateLifecycleRequest = serde_json::from_slice(message.payload())
        .map_err(|_| PrivateLifecycleError::InvalidPayload)?;
    request
        .validate()
        .map_err(|_| PrivateLifecycleError::InvalidPayload)?;
    if request.lease.caller_subject != *message.subject()
        || request.lease.host_identity != *message.host_identity()
    {
        return Err(PrivateLifecycleError::AuthenticationFailed);
    }
    Ok(request)
}

/// Retained generic adapter seam; Linux uses its store journal directly.
/// It remains fail-closed and is not a public authority boundary.
pub(crate) trait PrivateLifecycleAdapter {
    fn dispatch(
        &mut self,
        handoff: PrivateLifecycleHandoff,
    ) -> Result<PrivateLifecycleResponse, PrivateLifecycleError>;
}

#[derive(Debug, Default)]
pub(crate) struct UnavailablePrivateLifecycleAdapter;

impl UnavailablePrivateLifecycleAdapter {
    /// Refuse an MCP lifecycle request at the private authority boundary.
    ///
    /// Public MCP parameters deliberately do not contain the private lease
    /// identity required by [`PrivateLifecycleRequest`]. They therefore must
    /// not be promoted into a private request or passed to a store mutator.
    /// Still perform the same authenticated-channel checks as the private
    /// decoder before the unavailable adapter returns its stable refusal.
    // Keep the mutable receiver aligned with the stateful adapter boundary;
    // this fail-closed implementation does not inspect adapter state yet.
    #[allow(clippy::unused_self)]
    pub(crate) fn refuse_authenticated_mcp(
        &mut self,
        message: &AuthenticatedMessage<'_>,
        authority: &PreparedAuthority,
    ) -> Result<(), PrivateLifecycleError> {
        if message.assurance() != AuthenticationAssurance::LinuxMessageAuthenticated {
            return Err(PrivateLifecycleError::AuthenticationFailed);
        }
        message.revalidate(authority)?;
        Err(PrivateLifecycleError::AdapterUnavailable)
    }
}

impl PrivateLifecycleAdapter for UnavailablePrivateLifecycleAdapter {
    #[allow(clippy::unused_self)]
    fn dispatch(
        &mut self,
        _handoff: PrivateLifecycleHandoff,
    ) -> Result<PrivateLifecycleResponse, PrivateLifecycleError> {
        Err(PrivateLifecycleError::AdapterUnavailable)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::{
        automation::{
            contracts::{
                CallerSubject, HostIdentity, IdentityLeaseRequest, IdentityLeaseResponse, LeaseId,
                LeaseReasonCode, RequestedTtlSeconds,
            },
            policy::test_support::effective_policy,
        },
        model::AutomationConcurrencyMode,
    };

    fn active_lease() -> IdentityLeaseResponse {
        serde_json::from_str(include_str!(
            "../../schemas/examples/identity-lease-active.v1.json"
        ))
        .expect("active lease fixture is valid")
    }

    fn renew_request() -> PrivateLifecycleRequest {
        PrivateLifecycleRequest {
            schema: PrivateLifecycleSchema,
            operation: PrivateLifecycleOperation::Renew,
            client_request_id: "private-lifecycle-test".parse().expect("request id"),
            lease: active_lease(),
            requested_ttl_seconds: Some(
                RequestedTtlSeconds::from_seconds(300).expect("bounded ttl"),
            ),
            reason: None,
        }
    }

    fn renew_policy(request: &PrivateLifecycleRequest) -> PrivateLifecyclePolicyInput {
        let mut signed: IdentityLeaseRequest = serde_json::from_str(include_str!(
            "../../schemas/examples/identity-lease-request.v1.json"
        ))
        .expect("signed request fixture");
        signed.client_request_id = request.client_request_id.clone();
        signed.work_order_authorization.client_request_id = request.client_request_id.clone();
        signed.requested_ttl_seconds = request.requested_ttl_seconds.expect("renew request ttl");
        let caller: CallerSubject = request.lease.caller_subject.clone();
        let host: HostIdentity = request.lease.host_identity.clone();
        let mut policy = effective_policy(
            &signed,
            &caller,
            &host,
            AutomationConcurrencyMode::Exclusive,
            request.lease.isolation.expect("lease isolation"),
            None,
            [3, 4, 5, 6],
        );
        policy.auth_mode = request.lease.auth_mode.expect("lease auth mode");
        PrivateLifecyclePolicyInput::new(policy)
    }

    fn renew_handoff() -> (PrivateLifecycleRequest, PrivateLifecycleExecutionBinding) {
        let request = renew_request();
        let binding = PrivateLifecycleExecutionBinding::from_request(&request)
            .expect("request execution binding");
        (request, binding)
    }

    #[test]
    fn private_wire_preserves_identity_metadata_without_row_version() {
        let request = renew_request();
        request.validate().expect("request invariants");
        let encoded = serde_json::to_value(&request).expect("private request encoding");
        assert!(
            encoded
                .get("lease")
                .and_then(|value| value.get("execution_handle"))
                .is_some()
        );
        assert!(
            encoded
                .get("lease")
                .and_then(|value| value.get("fencing_generation"))
                .is_some()
        );
        assert!(encoded.get("row_version").is_none());
        assert!(
            encoded
                .get("lease")
                .and_then(|value| value.get("row_version"))
                .is_none()
        );
        let decoded: PrivateLifecycleRequest =
            serde_json::from_value(encoded).expect("private request decoding");
        assert_eq!(decoded, request);
    }

    #[test]
    fn response_requires_exact_request_binding() {
        let request = renew_request();
        let mut renewed_lease = request.lease.clone();
        renewed_lease.status = LeaseStatus::Renewing;
        renewed_lease.fencing_generation =
            Some(FencingGeneration::from_value(2).expect("renewed fencing generation"));
        let response = PrivateLifecycleResponse {
            schema: PrivateLifecycleSchema,
            operation: request.operation,
            client_request_id: request.client_request_id.clone(),
            result: PrivateLifecycleResult::Lease {
                lease: Box::new(renewed_lease),
            },
        };
        response.validate_for(&request).expect("bound response");

        let mut wrong = request.clone();
        wrong.lease.lease_id = "lease_01ARZ3NDEKTSV4RRFFQ69G5FB1"
            .parse::<LeaseId>()
            .expect("lease id");
        assert!(response.validate_for(&wrong).is_err());
    }

    #[test]
    fn handoff_requires_current_policy_for_renewal() {
        let (request, binding) = renew_handoff();
        assert!(matches!(
            PrivateLifecycleHandoff::new(request, binding, None, None),
            Err(PrivateLifecycleError::CurrentPolicyMissing)
        ));
    }

    #[test]
    fn handoff_rejects_stale_fencing_generation() {
        let request = renew_request();
        let stale = PrivateLifecycleExecutionBinding::new(
            request
                .lease
                .execution_handle
                .clone()
                .expect("execution handle"),
            FencingGeneration::from_value(2).expect("fencing generation"),
        );
        assert!(matches!(
            PrivateLifecycleHandoff::new(
                request.clone(),
                stale,
                None,
                Some(renew_policy(&request)),
            ),
            Err(PrivateLifecycleError::ExecutionBindingMismatch)
        ));
    }

    #[test]
    fn handoff_rejects_stale_execution_handle() {
        let request = renew_request();
        let stale = PrivateLifecycleExecutionBinding::new(
            "exec_01ARZ3NDEKTSV4RRFFQ69G5FB2"
                .parse()
                .expect("execution handle"),
            request
                .lease
                .fencing_generation
                .expect("fencing generation"),
        );
        assert!(matches!(
            PrivateLifecycleHandoff::new(
                request.clone(),
                stale,
                None,
                Some(renew_policy(&request)),
            ),
            Err(PrivateLifecycleError::ExecutionBindingMismatch)
        ));
    }

    #[test]
    fn handoff_rejects_mismatched_operation_reason() {
        let (request, binding) = renew_handoff();
        assert!(matches!(
            PrivateLifecycleHandoff::new(
                request,
                binding,
                Some(LeaseReasonCode::OperatorRevoked),
                None,
            ),
            Err(PrivateLifecycleError::ReasonMismatch)
        ));
    }

    #[test]
    fn handoff_rejects_policy_bound_to_another_lease() {
        let (request, binding) = renew_handoff();
        let mut policy = renew_policy(&request).policy;
        policy.host_identity = "host:another-runner".parse().expect("host identity");
        assert!(matches!(
            PrivateLifecycleHandoff::new(
                request,
                binding,
                None,
                Some(PrivateLifecyclePolicyInput::new(policy)),
            ),
            Err(PrivateLifecycleError::CurrentPolicyMismatch)
        ));
    }

    #[test]
    fn valid_handoff_keeps_row_version_out_of_the_typed_contract() {
        let (request, binding) = renew_handoff();
        let handoff = PrivateLifecycleHandoff::new(
            request,
            binding,
            None,
            Some(renew_policy(&renew_request())),
        )
        .expect("valid handoff");
        assert!(handoff.current_policy().is_some());
        assert!(!format!("{handoff:?}").contains("row_version"));
    }

    #[test]
    fn unavailable_adapter_fails_closed() {
        let mut adapter = UnavailablePrivateLifecycleAdapter;
        let (request, binding) = renew_handoff();
        let handoff = PrivateLifecycleHandoff::new(
            request.clone(),
            binding,
            None,
            Some(renew_policy(&request)),
        )
        .expect("valid handoff");
        assert_eq!(
            adapter.dispatch(handoff),
            Err(PrivateLifecycleError::AdapterUnavailable)
        );
    }
}
