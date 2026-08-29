//! Closed typed MCP request parameters and response payloads.
//!
//! All parameter types use `deny_unknown_fields` and carry only canonical types
//! from the contracts module, never arbitrary `Value`, paths, credentials, or
//! authority metadata.

use serde::Deserialize;

use super::super::contracts::{
    AgentRole, ClientRequestId, EnvironmentName, IdentityLeaseRequest, LeaseId,
    ProbeTimeoutMilliseconds, ProfileRef, ProfileUid, RequestedTtlSeconds,
};

/// Typed parameters for profile readiness check.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileCheckParams {
    pub(crate) client_request_id: ClientRequestId,
    pub(crate) profile_ref: ProfileRef,
    pub(crate) profile_uid: ProfileUid,
    pub(crate) environment: EnvironmentName,
    pub(crate) role: AgentRole,
    pub(crate) probe_timeout_milliseconds: ProbeTimeoutMilliseconds,
}

/// Typed parameters for profile resolution; reuses complete `IdentityLeaseRequest`
/// rather than inventing authority fields.
pub type ProfileResolveParams = IdentityLeaseRequest;

/// Typed parameters for lease inspection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseInspectParams {
    pub(crate) client_request_id: ClientRequestId,
    pub(crate) lease_id: LeaseId,
}

/// Typed parameters for lease renewal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseRenewParams {
    pub(crate) client_request_id: ClientRequestId,
    pub(crate) lease_id: LeaseId,
    /// The requested renewal interval.  Policy and signed maximum-session
    /// bounds are re-evaluated by the authenticated service; this is not a
    /// caller-supplied control or fencing value.
    pub(crate) requested_ttl_seconds: RequestedTtlSeconds,
}

/// Typed parameters for lease revocation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseRevokeParams {
    pub(crate) client_request_id: ClientRequestId,
    pub(crate) lease_id: LeaseId,
}

/// Closed set of valid lease close reasons.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum CloseReason {
    Completed,
    WorkerFailed,
}

/// Typed parameters for lease closure.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseCloseParams {
    pub(crate) client_request_id: ClientRequestId,
    pub(crate) lease_id: LeaseId,
    pub(crate) reason: CloseReason,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParamsDecodeError;

/// Closed enum of all valid MCP tool parameters. Empty params tools (`ProfileList`,
/// `ServiceHealth`) are represented by unit. All lease-control tools have strictly
/// typed parameters; no arbitrary `Value`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum McpToolParams {
    /// `ProfileList` accepts only empty params.
    ProfileList,
    /// `ProfileCheck` carries strictly typed readiness params.
    ProfileCheck(ProfileCheckParams),
    /// `ProfileResolve` carries the complete `IdentityLeaseRequest`.
    ProfileResolve(Box<ProfileResolveParams>),
    /// `LeaseAcquire` carries the complete `IdentityLeaseRequest`.
    LeaseAcquire(Box<IdentityLeaseRequest>),
    /// `LeaseRenew` carries renewal params.
    LeaseRenew(LeaseRenewParams),
    /// `LeaseInspect` carries inspection params.
    LeaseInspect(LeaseInspectParams),
    /// `LeaseRevoke` carries revocation params.
    LeaseRevoke(LeaseRevokeParams),
    /// `LeaseClose` carries closure params with reason code.
    LeaseClose(LeaseCloseParams),
    /// `ServiceHealth` accepts only empty params.
    ServiceHealth,
}

/// Decode raw params into strictly typed `McpToolParams` for a given operation.
/// Returns [`ParamsDecodeError`] if params are invalid for the operation.
pub(crate) fn decode_tool_params(
    operation: super::super::contracts::AutomationOperation,
    params: &serde_json::Map<String, serde_json::Value>,
) -> Result<McpToolParams, ParamsDecodeError> {
    let value = serde_json::Value::Object(params.clone());
    match operation {
        super::super::contracts::AutomationOperation::ProfileList
        | super::super::contracts::AutomationOperation::ServiceHealth => {
            if params.is_empty() {
                match operation {
                    super::super::contracts::AutomationOperation::ProfileList => {
                        Ok(McpToolParams::ProfileList)
                    }
                    super::super::contracts::AutomationOperation::ServiceHealth => {
                        Ok(McpToolParams::ServiceHealth)
                    }
                    _ => unreachable!(),
                }
            } else {
                Err(ParamsDecodeError)
            }
        }
        super::super::contracts::AutomationOperation::ProfileReadiness => {
            serde_json::from_value::<ProfileCheckParams>(value)
                .map(McpToolParams::ProfileCheck)
                .map_err(|_| ParamsDecodeError)
        }
        super::super::contracts::AutomationOperation::ProfileResolve => {
            serde_json::from_value::<ProfileResolveParams>(value)
                .map(|params| McpToolParams::ProfileResolve(Box::new(params)))
                .map_err(|_| ParamsDecodeError)
        }
        super::super::contracts::AutomationOperation::LeaseAcquire => {
            serde_json::from_value::<IdentityLeaseRequest>(value)
                .map(|params| McpToolParams::LeaseAcquire(Box::new(params)))
                .map_err(|_| ParamsDecodeError)
        }
        super::super::contracts::AutomationOperation::LeaseRenew => {
            serde_json::from_value::<LeaseRenewParams>(value)
                .map(McpToolParams::LeaseRenew)
                .map_err(|_| ParamsDecodeError)
        }
        super::super::contracts::AutomationOperation::LeaseInspect => {
            serde_json::from_value::<LeaseInspectParams>(value)
                .map(McpToolParams::LeaseInspect)
                .map_err(|_| ParamsDecodeError)
        }
        super::super::contracts::AutomationOperation::LeaseRevoke => {
            serde_json::from_value::<LeaseRevokeParams>(value)
                .map(McpToolParams::LeaseRevoke)
                .map_err(|_| ParamsDecodeError)
        }
        super::super::contracts::AutomationOperation::LeaseClose => {
            serde_json::from_value::<LeaseCloseParams>(value)
                .map(McpToolParams::LeaseClose)
                .map_err(|_| ParamsDecodeError)
        }
        super::super::contracts::AutomationOperation::ExecutionStart => Err(ParamsDecodeError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_check_params_deserializes_with_exact_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "profile_ref": "codex:automation-production",
            "profile_uid": "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "environment": "production",
            "role": "implementer",
            "probe_timeout_milliseconds": 5000
        });
        let result = serde_json::from_value::<ProfileCheckParams>(json);
        assert!(result.is_ok());
    }

    #[test]
    fn profile_check_params_rejects_unknown_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "profile_ref": "codex:automation-production",
            "profile_uid": "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "environment": "production",
            "role": "implementer",
            "unknown_field": "value"
        });
        let result = serde_json::from_value::<ProfileCheckParams>(json);
        assert!(result.is_err());
    }

    #[test]
    fn profile_check_params_rejects_missing_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "profile_ref": "codex:automation-production",
            "profile_uid": "profile_01ARZ3NDEKTSV4RRFFQ69G5FAV"
        });
        let result = serde_json::from_value::<ProfileCheckParams>(json);
        assert!(result.is_err());
    }

    #[test]
    fn lease_inspect_params_deserializes_with_exact_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2"
        });
        let result = serde_json::from_value::<LeaseInspectParams>(json);
        assert!(result.is_ok());
    }

    #[test]
    fn lease_inspect_params_rejects_unknown_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "unknown": true
        });
        let result = serde_json::from_value::<LeaseInspectParams>(json);
        assert!(result.is_err());
    }

    #[test]
    fn lease_renew_params_deserializes_with_exact_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "requested_ttl_seconds": 900
        });
        let result = serde_json::from_value::<LeaseRenewParams>(json);
        assert!(result.is_ok());
    }

    #[test]
    fn lease_renew_params_rejects_unknown_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "requested_ttl_seconds": 900,
            "extra": "field"
        });
        let result = serde_json::from_value::<LeaseRenewParams>(json);
        assert!(result.is_err());
    }

    #[test]
    fn lease_renew_params_requires_a_bounded_ttl() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2"
        });
        assert!(serde_json::from_value::<LeaseRenewParams>(json).is_err());
        let too_large = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "requested_ttl_seconds": 0
        });
        assert!(serde_json::from_value::<LeaseRenewParams>(too_large).is_err());
    }

    #[test]
    fn all_lifecycle_params_reject_private_control_fields() {
        for forbidden in ["expected_row_version", "fencing_generation"] {
            let mut renew = serde_json::json!({
                "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
                "requested_ttl_seconds": 900
            });
            renew[forbidden] = serde_json::json!(1);
            assert!(
                serde_json::from_value::<LeaseRenewParams>(renew).is_err(),
                "MCP must not accept {forbidden} for renew"
            );

            let mut revoke = serde_json::json!({
                "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2"
            });
            revoke[forbidden] = serde_json::json!(1);
            assert!(
                serde_json::from_value::<LeaseRevokeParams>(revoke).is_err(),
                "MCP must not accept {forbidden} for revoke"
            );

            let mut close = serde_json::json!({
                "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
                "reason": "completed"
            });
            close[forbidden] = serde_json::json!(1);
            assert!(
                serde_json::from_value::<LeaseCloseParams>(close).is_err(),
                "MCP must not accept {forbidden} for close"
            );
        }
    }

    #[test]
    fn lease_revoke_params_deserializes_with_exact_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2"
        });
        let result = serde_json::from_value::<LeaseRevokeParams>(json);
        assert!(result.is_ok());
    }

    #[test]
    fn lease_revoke_params_rejects_unknown_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "extra": "field"
        });
        let result = serde_json::from_value::<LeaseRevokeParams>(json);
        assert!(result.is_err());
    }

    #[test]
    fn lease_close_params_deserializes_completed() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "reason": "completed"
        });
        let Ok(params) = serde_json::from_value::<LeaseCloseParams>(json) else {
            panic!("expected successful deserialization");
        };
        assert_eq!(params.reason, CloseReason::Completed);
    }

    #[test]
    fn lease_close_params_deserializes_worker_failed() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "reason": "worker-failed"
        });
        let Ok(params) = serde_json::from_value::<LeaseCloseParams>(json) else {
            panic!("expected successful deserialization");
        };
        assert_eq!(params.reason, CloseReason::WorkerFailed);
    }

    #[test]
    fn lease_close_params_rejects_unknown_reason() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "reason": "operator-revoked"
        });
        let result = serde_json::from_value::<LeaseCloseParams>(json);
        assert!(result.is_err());
    }

    #[test]
    fn lease_close_params_rejects_unknown_fields() {
        let json = serde_json::json!({
            "client_request_id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "lease_id": "lease_01ARZ3NDEKTSV4RRFFQ69G5FA2",
            "reason": "completed",
            "extra": "field"
        });
        let result = serde_json::from_value::<LeaseCloseParams>(json);
        assert!(result.is_err());
    }

    #[test]
    fn lease_acquire_from_published_fixture() {
        let Ok(fixture) = serde_json::from_str(include_str!(
            "../../../schemas/examples/identity-lease-request.v1.json"
        )) else {
            panic!("failed to parse fixture JSON");
        };
        let Ok(_) = serde_json::from_value::<IdentityLeaseRequest>(fixture) else {
            panic!("failed to deserialize IdentityLeaseRequest from fixture");
        };
    }

    #[test]
    fn lifecycle_params_match_published_strict_examples() {
        let Ok(inspect) = serde_json::from_str::<LeaseInspectParams>(include_str!(
            "../../../schemas/examples/lease-inspect-request.v1.json"
        )) else {
            panic!("failed to deserialize lease inspection example");
        };
        let Ok(renew) = serde_json::from_str::<LeaseRenewParams>(include_str!(
            "../../../schemas/examples/lease-renew-request.v1.json"
        )) else {
            panic!("failed to deserialize lease renewal example");
        };
        let Ok(revoke) = serde_json::from_str::<LeaseRevokeParams>(include_str!(
            "../../../schemas/examples/lease-revoke-request.v1.json"
        )) else {
            panic!("failed to deserialize lease revocation example");
        };
        let Ok(close) = serde_json::from_str::<LeaseCloseParams>(include_str!(
            "../../../schemas/examples/lease-close-request.v1.json"
        )) else {
            panic!("failed to deserialize lease closure example");
        };

        assert_eq!(inspect.lease_id, renew.lease_id);
        assert_eq!(renew.lease_id, revoke.lease_id);
        assert_eq!(revoke.lease_id, close.lease_id);
        assert_eq!(close.reason, CloseReason::Completed);
    }
}
