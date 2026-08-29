//! Crate-private JSON-RPC 2.0 wire contracts and the bounded MCP tool registry.
//!
//! This module defines only the strict request/response/error envelope and the
//! fixed nine-tool registry that maps each supported MCP tool name to its
//! [`AutomationOperation`], matching PRD section 12.2 exactly. It does not
//! serve stdio or sockets, spawn execution, or mutate the durable store;
//! those are later, separately scoped slices.
//!
//! Parsing does not authenticate or grant authority; future dispatch must
//! retain and consume the exact authenticated input octets rather than
//! reserialize [`McpRequest`].

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::fmt;

use super::contracts::{AutomationError, AutomationErrorCode, AutomationOperation};

pub(crate) mod contracts;

const JSONRPC_VERSION: &str = "2.0";

/// The single shared cap on inbound record size, enforced inside
/// [`parse_request`] itself so no direct parse caller can bypass it.
pub(crate) const MAX_RECORD_BYTES: usize = 64 * 1024;

/// The fixed `"2.0"` protocol tag; any other value is rejected.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) struct McpVersion;

impl Serialize for McpVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(JSONRPC_VERSION)
    }
}

impl<'de> Deserialize<'de> for McpVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if String::deserialize(deserializer)? == JSONRPC_VERSION {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(
                "unsupported jsonrpc version; expected \"2.0\"",
            ))
        }
    }
}

/// A bounded JSON-RPC request ID: a string (≤128 UTF-8 bytes) or signed integer.
///
/// String IDs exceeding 128 UTF-8 bytes are rejected as invalid.
/// Null is never allowed in requests; for error responses, use `Option<McpRequestId>`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub(crate) enum McpRequestId {
    String(String),
    Number(i64),
}

impl<'de> Deserialize<'de> for McpRequestId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::Null => Err(serde::de::Error::custom("request id cannot be null")),
            Value::String(s) => {
                if s.len() > 128 {
                    Err(serde::de::Error::custom(
                        "string id exceeds 128 UTF-8 bytes",
                    ))
                } else {
                    Ok(McpRequestId::String(s))
                }
            }
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(McpRequestId::Number(i))
                } else {
                    Err(serde::de::Error::custom("request id number out of range"))
                }
            }
            _ => Err(serde::de::Error::custom(
                "request id must be string or number",
            )),
        }
    }
}

/// A bounded request params field: a JSON object, never null, arrays, or scalars.
///
/// This type ensures that `params` is structurally a JSON object before any
/// tool-specific deserialization, preventing scalar or array payloads.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct McpParams(serde_json::Map<String, Value>);

impl fmt::Debug for McpParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Params are intentionally redacted to prevent exposure of signed authority metadata
        write!(f, "McpParams({})", self.0.len())
    }
}

impl<'de> Deserialize<'de> for McpParams {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::Object(map) => Ok(McpParams(map)),
            _ => Err(serde::de::Error::custom(
                "params must be a JSON object, not null, array, or scalar",
            )),
        }
    }
}

/// Raw envelope for internal deserialization only; discarded after params decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpRequestRaw {
    jsonrpc: McpVersion,
    id: McpRequestId,
    method: String,
    params: McpParams,
}

/// A fully-owned, typed JSON-RPC 2.0 request with `AutomationOperation` and
/// strictly typed tool parameters. Params are decoded exactly once via the
/// contracts decoder, and no raw Value escapes this layer.
///
/// The exact input octets are retained in `authenticated_input` for future
/// authenticated dispatch; future layers must consume these original bytes
/// rather than reserializing the parsed structure.
#[derive(Eq, PartialEq)]
pub(crate) struct McpRequest {
    pub(crate) id: McpRequestId,
    pub(crate) operation: AutomationOperation,
    params: contracts::McpToolParams,
    authenticated_input: Box<[u8]>,
}

impl McpRequest {
    /// Return the exact input octets for authenticated dispatch.
    ///
    /// Future authenticated layers must consume this original payload rather
    /// than reserializing the parsed fields, ensuring signature verification
    /// binds to the same byte sequence that was validated during parse.
    pub(crate) fn authenticated_payload(&self) -> &[u8] {
        &self.authenticated_input
    }

    pub(crate) fn params(&self) -> &contracts::McpToolParams {
        &self.params
    }
}

impl fmt::Debug for McpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpRequest")
            .field("id", &self.id)
            .field("operation", &self.operation)
            .field("params", &"<redacted>")
            .field("authenticated_input", &"<redacted>")
            .finish()
    }
}

/// A strict, redacted JSON-RPC 2.0 error body.
///
/// `data`, when present, is always the existing secret-free
/// [`AutomationError`] contract type; it is structurally incapable of
/// carrying credentials, argv, environment values, executable paths, raw
/// store rows, process IDs, or other authority internals.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpErrorBody {
    pub(crate) code: i64,
    pub(crate) message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) data: Option<AutomationError>,
}

/// A strict JSON-RPC 2.0 error envelope.
///
/// The `id` field is nullable: `None` (serialized as JSON null) for
/// malformed, oversized, or duplicate-key input where no trustworthy ID
/// exists; `Some(id)` when the payload was a syntactically well-formed,
/// unique-key object carrying a valid bounded ID, even if later envelope,
/// params, version, or method validation fails.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpErrorResponse {
    jsonrpc: McpVersion,
    pub(crate) id: Option<McpRequestId>,
    pub(crate) error: McpErrorBody,
}

impl McpErrorResponse {
    /// Build an error response for a transport/protocol-level failure that
    /// precedes knowledge of an [`AutomationOperation`] (e.g. an unknown
    /// tool). Carries no `data`.
    pub(crate) fn protocol(id: Option<McpRequestId>, error: McpProtocolError) -> Self {
        Self {
            jsonrpc: McpVersion,
            id,
            error: McpErrorBody {
                code: error.code(),
                message: error.message().to_string(),
                data: None,
            },
        }
    }

    /// Build an error response from an existing, already-validated
    /// [`AutomationError`]. The wire `message` is a fixed, generic string;
    /// the stable machine-readable code lives only in `data`.
    pub(crate) fn redacted(id: Option<McpRequestId>, error: AutomationError) -> Self {
        // Keep this boundary fail-closed even if a future service error mapper
        // accidentally constructs an operation/code/lease combination that is
        // not valid for the published automation-error contract.  Never emit
        // the malformed value; an opaque common error is still safe to expose.
        let error = if error.validate().is_ok() {
            error
        } else {
            AutomationError {
                schema: super::contracts::AutomationErrorSchema,
                operation: error.operation,
                code: AutomationErrorCode::InternalError,
                client_request_id: None,
                lease_id: None,
            }
        };
        Self {
            jsonrpc: McpVersion,
            id,
            error: McpErrorBody {
                code: -32000,
                message: "automation request refused".to_string(),
                data: Some(error),
            },
        }
    }
}

/// A stable, non-secret transport/protocol-level failure category, using the
/// standard JSON-RPC 2.0 reserved error codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum McpProtocolError {
    ParseError,
    InvalidRequest,
    MethodNotFound,
}

impl McpProtocolError {
    pub(crate) const fn code(self) -> i64 {
        match self {
            Self::ParseError => -32700,
            Self::InvalidRequest => -32600,
            Self::MethodNotFound => -32601,
        }
    }

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::ParseError => "parse error",
            Self::InvalidRequest => "invalid request",
            Self::MethodNotFound => "method not found",
        }
    }
}

fn classify(error: &serde_json::Error) -> McpProtocolError {
    if error.is_syntax() || error.is_eof() {
        McpProtocolError::ParseError
    } else {
        McpProtocolError::InvalidRequest
    }
}

/// Validate document shape ahead of envelope deserialization: exactly one
/// JSON value (trailing content is a parse error) whose objects use unique
/// keys at every depth (a duplicate is an invalid request).
fn check_document(payload: &[u8]) -> Result<(), McpProtocolError> {
    crate::automation::json::validate_unique_document(payload).map_err(|error| classify(&error))?;
    Ok(())
}

/// Strictly decode one JSON-RPC 2.0 request from a bounded byte payload.
///
/// Enforces, in order: the shared [`MAX_RECORD_BYTES`] input bound, the
/// single-document unique-key pre-pass ([`check_document`]), strict envelope
/// deserialization (unknown/missing fields, `null` or oversized IDs, wrong
/// `jsonrpc` tag, non-object params), the fixed tool registry, and params
/// validation per operation using the typed contracts decoder.
///
/// The exact input octets are copied and retained in the returned
/// [`McpRequest`] for future authenticated dispatch.
pub(crate) fn parse_request(payload: &[u8]) -> Result<McpRequest, McpProtocolError> {
    if payload.len() > MAX_RECORD_BYTES {
        return Err(McpProtocolError::ParseError);
    }
    check_document(payload)?;
    let raw: McpRequestRaw = serde_json::from_slice(payload).map_err(|error| classify(&error))?;
    let operation = resolve_tool(&raw.method)?;
    let Ok(params) = contracts::decode_tool_params(operation, &raw.params.0) else {
        return Err(McpProtocolError::InvalidRequest);
    };
    Ok(McpRequest {
        id: raw.id,
        operation,
        params,
        authenticated_input: payload.to_vec().into_boxed_slice(),
    })
}

/// The exact, fixed set of nine bounded MCP tool names and the
/// [`AutomationOperation`] each one maps to, per PRD section 12.2.
///
/// This is the complete registry: no other tool name is accepted, and no
/// tool here accepts execution spawning or store-mutating semantics beyond
/// what the mapped operation already defines elsewhere.
const MCP_TOOLS: [(&str, AutomationOperation); 9] = [
    ("ctxlane_list_profiles", AutomationOperation::ProfileList),
    (
        "ctxlane_check_profile",
        AutomationOperation::ProfileReadiness,
    ),
    (
        "ctxlane_resolve_profile",
        AutomationOperation::ProfileResolve,
    ),
    (
        "ctxlane_acquire_identity_lease",
        AutomationOperation::LeaseAcquire,
    ),
    (
        "ctxlane_renew_identity_lease",
        AutomationOperation::LeaseRenew,
    ),
    (
        "ctxlane_get_identity_lease",
        AutomationOperation::LeaseInspect,
    ),
    (
        "ctxlane_revoke_identity_lease",
        AutomationOperation::LeaseRevoke,
    ),
    (
        "ctxlane_close_identity_lease",
        AutomationOperation::LeaseClose,
    ),
    ("ctxlane_health", AutomationOperation::ServiceHealth),
];

/// Resolve a tool name to its [`AutomationOperation`], rejecting anything
/// outside the fixed nine-tool registry.
pub(crate) fn resolve_tool(method: &str) -> Result<AutomationOperation, McpProtocolError> {
    MCP_TOOLS
        .iter()
        .find(|(name, _)| *name == method)
        .map(|(_, operation)| *operation)
        .ok_or(McpProtocolError::MethodNotFound)
}

/// Typed success result for `ProfileList` with schema string and secret-free metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileListResult {
    schema: String,
    pub(crate) profiles: Vec<crate::model::AutomationProfileView>,
}

impl ProfileListResult {
    const SCHEMA: &'static str = "ctxlane.profile-list/v1";

    pub(crate) fn new(profiles: Vec<crate::model::AutomationProfileView>) -> Self {
        Self {
            schema: Self::SCHEMA.to_owned(),
            profiles,
        }
    }
}

/// Typed success result for `ServiceHealth` with schema string and
/// capability-free booleans.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceHealthResult {
    schema: String,
    pub(crate) process_liveness: bool,
    pub(crate) store_available: bool,
    pub(crate) recovery_complete: bool,
    pub(crate) controller_channel_ready: bool,
    pub(crate) policy_trust_root_valid: bool,
    pub(crate) profile_readiness: bool,
    pub(crate) harness_ready: bool,
    pub(crate) capacity_available: bool,
    pub(crate) audit_export_healthy: bool,
    pub(crate) ready: bool,
}

impl ServiceHealthResult {
    const SCHEMA: &'static str = "ctxlane.service-health/v1";

    #[must_use]
    pub(crate) fn from_authenticated_service(
        store: crate::automation::store::ReadyStoreHealth,
    ) -> Self {
        let process_liveness = true;
        let controller_channel_ready = true;
        let policy_trust_root_valid = true;
        let profile_readiness = false;
        let harness_ready = false;
        let capacity_available = false;
        let audit_export_healthy = false;
        let ready = process_liveness
            && store.store_available
            && store.recovery_complete
            && controller_channel_ready
            && policy_trust_root_valid
            && profile_readiness
            && harness_ready
            && capacity_available
            && audit_export_healthy;
        Self {
            schema: Self::SCHEMA.to_owned(),
            process_liveness,
            store_available: store.store_available,
            recovery_complete: store.recovery_complete,
            controller_channel_ready,
            policy_trust_root_valid,
            profile_readiness,
            harness_ready,
            capacity_available,
            audit_export_healthy,
            ready,
        }
    }
}

/// Strict typed JSON-RPC 2.0 success envelope with typed results only.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpSuccessResponse {
    jsonrpc: McpVersion,
    pub(crate) id: McpRequestId,
    result: SuccessResult,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
enum SuccessResult {
    ProfileList(ProfileListResult),
    ProfileReadiness(crate::automation::contracts::AutomationReadiness),
    ProfileResolve(ProfileResolutionResult),
    Lease(Box<LeaseResult>),
    ServiceHealth(ServiceHealthResult),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileResolutionResult {
    schema: String,
    pub(crate) profile_uid: crate::automation::contracts::ProfileUid,
    pub(crate) profile_ref: crate::automation::contracts::ProfileRef,
    pub(crate) provider: crate::automation::contracts::Provider,
    pub(crate) environment: crate::automation::contracts::EnvironmentName,
    pub(crate) role: crate::automation::contracts::AgentRole,
    pub(crate) readiness: crate::automation::contracts::AutomationReadiness,
}

/// Capability-free lease attribution for MCP. The durable lease response also
/// carries an execution handle for the private service path; that field is
/// intentionally not represented here and therefore cannot cross MCP.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseResult {
    schema: String,
    pub(crate) lease_id: crate::automation::contracts::LeaseId,
    pub(crate) status: crate::automation::contracts::LeaseStatus,
    pub(crate) tenant_id: crate::automation::contracts::TenantId,
    pub(crate) work_order_id: crate::automation::contracts::WorkOrderId,
    pub(crate) work_order_digest: crate::automation::contracts::Sha256Digest,
    pub(crate) run_id: crate::automation::contracts::RunId,
    pub(crate) attempt_id: crate::automation::contracts::AttemptId,
    pub(crate) role: crate::automation::contracts::AgentRole,
    pub(crate) provider: crate::automation::contracts::Provider,
    pub(crate) profile_uid: crate::automation::contracts::ProfileUid,
    pub(crate) profile_ref: crate::automation::contracts::ProfileRef,
    pub(crate) repository: crate::automation::contracts::RepositoryId,
    pub(crate) workspace_id: crate::automation::contracts::WorkspaceId,
    pub(crate) environment: crate::automation::contracts::EnvironmentName,
    pub(crate) caller_subject: crate::automation::contracts::CallerSubject,
    pub(crate) host_identity: crate::automation::contracts::HostIdentity,
    pub(crate) worker_identity: Option<crate::automation::contracts::WorkerIdentity>,
    pub(crate) principal_ref: Option<crate::automation::contracts::PrincipalRef>,
    pub(crate) workspace_ref: Option<crate::automation::contracts::WorkspaceRef>,
    pub(crate) auth_mode: Option<crate::automation::contracts::AutomationAuthMode>,
    pub(crate) issued_at: crate::automation::contracts::UtcTimestamp,
    pub(crate) expires_at: Option<crate::automation::contracts::UtcTimestamp>,
    pub(crate) maximum_expires_at: Option<crate::automation::contracts::UtcTimestamp>,
    pub(crate) isolation: Option<crate::automation::contracts::IsolationClassification>,
    pub(crate) effective_policy_digest: Option<crate::automation::contracts::Sha256Digest>,
    pub(crate) refusal_code: Option<crate::automation::contracts::RefusalCode>,
    pub(crate) reason_code: Option<crate::automation::contracts::LeaseReasonCode>,
}

impl LeaseResult {
    pub(crate) fn from_response(
        response: &crate::automation::contracts::IdentityLeaseResponse,
    ) -> Self {
        Self {
            schema: "ctxlane.lease-view/v1".to_owned(),
            lease_id: response.lease_id.clone(),
            status: response.status,
            tenant_id: response.tenant_id.clone(),
            work_order_id: response.work_order_id.clone(),
            work_order_digest: response.work_order_digest,
            run_id: response.run_id.clone(),
            attempt_id: response.attempt_id.clone(),
            role: response.role,
            provider: response.provider,
            profile_uid: response.profile_uid.clone(),
            profile_ref: response.profile_ref.clone(),
            repository: response.repository.clone(),
            workspace_id: response.workspace_id.clone(),
            environment: response.environment.clone(),
            caller_subject: response.caller_subject.clone(),
            host_identity: response.host_identity.clone(),
            worker_identity: response.worker_identity.clone(),
            principal_ref: response.principal_ref.clone(),
            workspace_ref: response.workspace_ref.clone(),
            auth_mode: response.auth_mode,
            issued_at: response.issued_at.clone(),
            expires_at: response.expires_at.clone(),
            maximum_expires_at: response.maximum_expires_at.clone(),
            isolation: response.isolation,
            effective_policy_digest: response.effective_policy_digest,
            refusal_code: response.refusal_code,
            reason_code: response.reason_code,
        }
    }

    pub(crate) fn from_inspection(view: &crate::automation::store::LeaseInspection) -> Self {
        Self {
            schema: "ctxlane.lease-view/v1".to_owned(),
            lease_id: view.lease_id.clone(),
            status: view.status,
            tenant_id: view.tenant_id.clone(),
            work_order_id: view.work_order_id.clone(),
            work_order_digest: view.work_order_digest,
            run_id: view.run_id.clone(),
            attempt_id: view.attempt_id.clone(),
            role: view.role,
            provider: view.provider,
            profile_uid: view.profile_uid.clone(),
            profile_ref: view.profile_ref.clone(),
            repository: view.repository.clone(),
            workspace_id: view.workspace_id.clone(),
            environment: view.environment.clone(),
            caller_subject: view.caller_subject.clone(),
            host_identity: view.host_identity.clone(),
            worker_identity: view.worker_identity.clone(),
            principal_ref: view.principal_ref.clone(),
            workspace_ref: view.workspace_ref.clone(),
            auth_mode: view.auth_mode,
            issued_at: view.issued_at.clone(),
            expires_at: view.expires_at.clone(),
            maximum_expires_at: view.maximum_expires_at.clone(),
            isolation: view.isolation,
            effective_policy_digest: view.effective_policy_digest,
            refusal_code: view.refusal_code,
            reason_code: view.reason_code,
        }
    }
}

impl ProfileResolutionResult {
    pub(crate) fn new(readiness: crate::automation::contracts::AutomationReadiness) -> Self {
        Self {
            schema: "ctxlane.profile-resolution/v1".to_owned(),
            profile_uid: readiness.profile_uid.clone(),
            profile_ref: readiness.profile_ref.clone(),
            provider: readiness.provider,
            environment: readiness.environment.clone(),
            role: readiness.role,
            readiness,
        }
    }
}

impl McpSuccessResponse {
    pub(crate) fn profile_list(
        id: McpRequestId,
        profiles: Vec<crate::model::AutomationProfileView>,
    ) -> Self {
        Self {
            jsonrpc: McpVersion,
            id,
            result: SuccessResult::ProfileList(ProfileListResult::new(profiles)),
        }
    }

    pub(crate) fn service_health(id: McpRequestId, health: ServiceHealthResult) -> Self {
        Self {
            jsonrpc: McpVersion,
            id,
            result: SuccessResult::ServiceHealth(health),
        }
    }

    pub(crate) fn profile_readiness(
        id: McpRequestId,
        readiness: crate::automation::contracts::AutomationReadiness,
    ) -> Self {
        Self {
            jsonrpc: McpVersion,
            id,
            result: SuccessResult::ProfileReadiness(readiness),
        }
    }

    pub(crate) fn profile_resolution(
        id: McpRequestId,
        readiness: crate::automation::contracts::AutomationReadiness,
    ) -> Self {
        Self {
            jsonrpc: McpVersion,
            id,
            result: SuccessResult::ProfileResolve(ProfileResolutionResult::new(readiness)),
        }
    }

    pub(crate) fn lease(
        id: McpRequestId,
        response: &crate::automation::contracts::IdentityLeaseResponse,
    ) -> Self {
        Self {
            jsonrpc: McpVersion,
            id,
            result: SuccessResult::Lease(Box::new(LeaseResult::from_response(response))),
        }
    }

    pub(crate) fn lease_inspection(
        id: McpRequestId,
        view: &crate::automation::store::LeaseInspection,
    ) -> Self {
        Self {
            jsonrpc: McpVersion,
            id,
            result: SuccessResult::Lease(Box::new(LeaseResult::from_inspection(view))),
        }
    }
}

/// Best-effort recovery of a response ID after [`parse_request`] refuses a
/// payload.
///
/// Returns `Some` only when the payload is bounded, syntactically well-formed
/// with unique keys, a JSON object, and its `id` member is itself a valid
/// bounded request ID. Every other failure mode — malformed JSON, oversized
/// input, duplicate keys, missing or invalid `id` — yields `None`, which
/// serializes as JSON null.
fn recover_response_id(payload: &[u8]) -> Option<McpRequestId> {
    if payload.len() > MAX_RECORD_BYTES || check_document(payload).is_err() {
        return None;
    }
    let document: Value = serde_json::from_slice(payload).ok()?;
    let id = document.as_object()?.get("id")?.clone();
    serde_json::from_value::<McpRequestId>(id).ok()
}

/// Safely recognize bounded JSON-RPC objects by unique-key parsing and
/// presence of `jsonrpc` or `method` fields. Never uses substring matching.
pub(crate) fn is_mcp_candidate(payload: &[u8]) -> bool {
    if payload.len() > MAX_RECORD_BYTES || check_document(payload).is_err() {
        return false;
    }
    let document: Value = match serde_json::from_slice(payload) {
        Ok(doc) => doc,
        Err(_) => return false,
    };
    let Some(object) = document.as_object() else {
        return false;
    };
    object.contains_key("jsonrpc") || object.contains_key("method")
}

/// Recognize an MCP-intended frame before full parsing so malformed, duplicate,
/// or oversized JSON-RPC records cannot fall through to the legacy lease path.
/// The legacy request envelope is identified by `schema` and never contains
/// these top-level JSON-RPC markers in its canonical form; a false positive is
/// fail-closed because it only produces a protocol error and no mutation.
pub(crate) fn is_mcp_frame(payload: &[u8]) -> bool {
    is_mcp_candidate(payload)
        || crate::automation::json::has_top_level_key(payload, "method")
        || crate::automation::json::has_top_level_key(payload, "jsonrpc")
}

/// Produce a stable, redacted MCP error when authenticated service dispatch
/// fails after the request envelope is parseable. Unparseable input uses the
/// normal null-ID protocol response.
pub(crate) fn handle_service_failure(input: &[u8]) -> Vec<u8> {
    let Ok(request) = parse_request(input) else {
        return handle_one_record(input);
    };
    let error = AutomationError {
        schema: super::contracts::AutomationErrorSchema,
        operation: request.operation,
        code: AutomationErrorCode::StoreUnavailable,
        client_request_id: None,
        lease_id: None,
    };
    let response = McpErrorResponse::redacted(Some(request.id), error);
    match serde_json::to_vec(&response) {
        Ok(bytes) if bytes.len() <= MAX_RECORD_BYTES => bytes,
        _ => handle_one_record(input),
    }
}

/// Handle a single bounded JSON-RPC 2.0 request-response cycle.
///
/// This slice is deliberately inert: it never accepts a caller-supplied
/// result, never dispatches a capability, and answers every record —
/// including a fully valid request — with a protocol error only. It
/// preserves a valid bounded request ID whenever the payload was a
/// well-formed unique-key object, and answers with a null ID otherwise.
/// Input and output are both bounded by [`MAX_RECORD_BYTES`].
pub(crate) fn handle_one_record(input: &[u8]) -> Vec<u8> {
    let (id, error) = match parse_request(input) {
        Ok(request) => (Some(request.id), McpProtocolError::ParseError),
        Err(error) => (recover_response_id(input), error),
    };
    let response = McpErrorResponse::protocol(id, error);
    match serde_json::to_vec(&response) {
        Ok(output) if output.len() <= MAX_RECORD_BYTES => output,
        _ => serde_json::to_vec(&McpErrorResponse::protocol(
            None,
            McpProtocolError::ParseError,
        ))
        .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests;
